"""Tests for v20.20 Enterprise PCI DSS v4.0.1 CDE, Segmentation Pentest, ASV Quarterly Scan, Req. 6.4.3 / 11.6.1 Payment Script Integrity & PAN Tokenization Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2020_pci_cde_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/pci-dss-v4-cde-asv-tokenization-audit"
TABLE = "k_pci_v4_cde_enclaves"
BANNED = "c" + "ov"
MARKER = "# ---------------- v20.20 enterprise PCI DSS v4.0.1 CDE"
COLUMNS = (
    "id", "org_id", "enclave_code", "enclave_name", "cde_scope_tier", "business_unit", "merchant_level",
    "annual_tx_volume_m", "pan_tokenization_enforced", "cde_mfa_all_access_enforced", "script_integrity_643_enforced",
    "tamper_alert_1161_enforced", "asv_quarterly_scan_passed", "asv_open_fail_findings", "segmentation_pentest_pct",
    "last_segmentation_pentest_date", "owner_team", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_enclaves", "total_annual_tx_volume_m", "pass_count", "warn_count", "fail_count", "tokenization_missing_count",
    "mfa_missing_count", "script_integrity_missing_count", "tamper_alert_missing_count", "asv_failing_enclaves",
    "total_asv_open_fail_findings", "avg_segmentation_pentest_pct", "overall_status", "compliance_crosswalk",
)
CROSSWALK = [
    "PCI-DSS-4.0.1-REQ-3.5", "PCI-DSS-4.0.1-REQ-6.4.3", "PCI-DSS-4.0.1-REQ-8.4.2", "PCI-DSS-4.0.1-REQ-11.3.2-ASV",
    "PCI-DSS-4.0.1-REQ-11.4.5-SEG", "PCI-DSS-4.0.1-REQ-11.6.1", "NIST-800-53R5-SC-7", "FIPS-140-3",
]
SEED_CODES = ["PCI-01", "PCI-02", "PCI-03", "PCI-04", "PCI-05", "PCI-06"]
TIERS = {"card_present_pos", "ecommerce_checkout", "token_vault_hsm", "payment_gateway_api", "call_center_moto"}


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ago(n):
    return (dt.date.today() - dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_pci_v4_cde_enclaves_table()
    c.execute("DELETE FROM k_pci_v4_cde_enclaves")


def _enc(c, code, name="Generic CDE Enclave", **kw):
    row = dict(
        org_id=1, enclave_code=code, enclave_name=name, cde_scope_tier="token_vault_hsm", business_unit="Payments",
        merchant_level="level_1_merchant", annual_tx_volume_m=100, pan_tokenization_enforced=1,
        cde_mfa_all_access_enforced=1, script_integrity_643_enforced=1, tamper_alert_1161_enforced=1,
        asv_quarterly_scan_passed=1, asv_open_fail_findings=0, segmentation_pentest_pct=99.0,
        last_segmentation_pentest_date=_ago(10), owner_team="Payments Security", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_pci_v4_cde_enclaves(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(z for z in d["enclaves"] if z["enclave_code"] == code)


def _codes(d):
    return [x["enclave_code"] for x in d["enclaves"]]


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2020_pci", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_2020_pci_v4_cde_enclaves_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_pci_v4_cde_enclaves ORDER BY enclave_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_pci_v4_cde_enclaves(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_auth_scope_and_schema_in_migrate(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code in (401, 403)
    seen = _auth(monkeypatch)
    _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(PCI_V4_CDE_ENCLAVES_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.PCI_V4_CDE_ENCLAVES_SCHEMA)
    scratch.executescript(kcontracts.PCI_V4_CDE_ENCLAVES_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_pci_v4_cde_enclaves)").fetchall()]
    scratch.execute("INSERT INTO k_pci_v4_cde_enclaves(org_id, enclave_code, enclave_name, cde_scope_tier, business_unit, merchant_level) VALUES(1, 'U-1', 'Unique One', 'token_vault_hsm', 'Pay', 'level_1_merchant')")
    scratch.execute("INSERT INTO k_pci_v4_cde_enclaves(org_id, enclave_code, enclave_name, cde_scope_tier, business_unit, merchant_level) VALUES(2, 'U-1', 'Other Org', 'token_vault_hsm', 'Pay', 'level_1_merchant')")
    try:
        scratch.execute("INSERT INTO k_pci_v4_cde_enclaves(org_id, enclave_code, enclave_name, cde_scope_tier, business_unit, merchant_level) VALUES(1, 'U-1', 'Unique Two', 'token_vault_hsm', 'Pay', 'level_1_merchant')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert 'authenticate(request, "compliance:read")' in block
    assert "date.today()" in block and "utcnow" not in block


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_pci_v4_cde_enclaves_table()
        c.execute("DROP TABLE IF EXISTS k_pci_v4_cde_enclaves")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_enclaves"] == 0 and s["overall_status"] == "pass"
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("overall_status", "compliance_crosswalk"))
    assert s["compliance_crosswalk"] == CROSSWALK
    assert d["enclaves"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_pci_v4_cde_enclaves)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Enclaves audited: 0" in r.text


def test_seeded_demo_idempotent_and_verdicts(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows(runs=3)
    with td:
        assert [r["enclave_code"] for r in rows] == SEED_CODES
        assert {r["cde_scope_tier"] for r in rows} == TIERS
        main_src = inspect.getsource(mod.main)
        assert "seed_2020_pci_v4_cde_enclaves_demo(s, org, A)" in main_src
        assert main_src.index("seed_1990_dora_ict_resilience_demo(s, org, A)") < main_src.index("seed_2020_pci_v4_cde_enclaves_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["enclave_code"]: x for x in d["enclaves"]}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_enclaves"] == 6
    assert s["total_annual_tx_volume_m"] == sum(r["annual_tx_volume_m"] for r in rows)
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["PCI-01"]["status"] == "fail" and m["PCI-01"]["cde_scope_tier"] == "ecommerce_checkout"
    assert m["PCI-02"]["status"] == "fail" and m["PCI-02"]["cde_scope_tier"] == "call_center_moto"
    assert m["PCI-03"]["status"] == "warn" and m["PCI-03"]["cde_scope_tier"] == "card_present_pos"
    assert m["PCI-04"]["status"] == "warn" and m["PCI-04"]["cde_scope_tier"] == "payment_gateway_api"
    assert m["PCI-05"]["status"] == "pass" and m["PCI-05"]["cde_scope_tier"] == "token_vault_hsm"
    assert m["PCI-06"]["status"] == "pass"
    assert s["overall_status"] == "fail"
    assert "payment_script_integrity_643_missing" in m["PCI-01"]["gaps"]
    assert "tamper_alert_1161_missing" in m["PCI-01"]["gaps"]
    assert "asv_open_fail_findings_present" in m["PCI-01"]["gaps"]
    assert "pan_tokenization_missing" in m["PCI-02"]["gaps"]
    assert "cde_mfa_842_missing" in m["PCI-02"]["gaps"]
    assert "segmentation_pentest_overdue" in m["PCI-02"]["gaps"]
    assert m["PCI-02"]["pentest_age_days"] == 400
    assert m["PCI-03"]["gaps"] == ["cde_segmentation_pentest_partial"]
    assert m["PCI-03"]["segmentation_pentest_pct"] == 94.0
    assert m["PCI-04"]["gaps"] == ["segmentation_pentest_aging"]
    assert m["PCI-04"]["pentest_age_days"] == 210
    assert m["PCI-05"]["gaps"] == [] and m["PCI-06"]["gaps"] == []
    assert m["PCI-06"]["segmentation_pentest_pct"] == 98.0 and m["PCI-06"]["pentest_age_days"] == 180
    assert s["tokenization_missing_count"] == 1 and s["mfa_missing_count"] == 1
    assert s["script_integrity_missing_count"] == 1 and s["tamper_alert_missing_count"] == 1
    assert s["asv_failing_enclaves"] == 1 and s["total_asv_open_fail_findings"] == 3
    exp = round(sum(r["segmentation_pentest_pct"] for r in rows) / 6, 1)
    assert s["avg_segmentation_pentest_pct"] == exp
    assert d["as_of_date"] == dt.date.today().isoformat()

    mod2 = _load_seed()
    with tempfile.TemporaryDirectory() as t2:
        db = os.path.join(t2, "demo.db")
        sqlite3.connect(db).close()
        sd = mod2.Seeder(db)
        mod2.seed_2020_pci_v4_cde_enclaves_demo(sd, 1, {})
        first = [tuple(r) for r in sd.db.execute("SELECT * FROM k_pci_v4_cde_enclaves ORDER BY enclave_code").fetchall()]
        mod2.seed_2020_pci_v4_cde_enclaves_demo(sd, 1, {})
        mod2.seed_2020_pci_v4_cde_enclaves_demo(sd, 1, {})
        again = [tuple(r) for r in sd.db.execute("SELECT * FROM k_pci_v4_cde_enclaves ORDER BY enclave_code").fetchall()]
        sd.db.close()
    assert len(first) == 6 and first == again


def test_all_seven_filters(monkeypatch):
    seen = _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    assert _codes(_get(client, cde_scope_tier="ecommerce_checkout")) == ["PCI-01"]
    assert _codes(_get(client, cde_scope_tier="CALL_CENTER_MOTO")) == ["PCI-02"]
    assert _codes(_get(client, cde_scope_tier="card_present_pos")) == ["PCI-03"]
    assert _codes(_get(client, cde_scope_tier="payment_gateway_api")) == ["PCI-04"]
    assert _codes(_get(client, cde_scope_tier="token_vault_hsm")) == ["PCI-05", "PCI-06"]
    assert _codes(_get(client, business_unit="Infrastructure Operations")) == ["PCI-06"]
    assert _codes(_get(client, business_unit="retail stores")) == ["PCI-03"]
    assert _codes(_get(client, merchant_level="level_1_merchant")) == ["PCI-01", "PCI-03"]
    assert _codes(_get(client, merchant_level="level_2_merchant")) == ["PCI-02"]
    assert _codes(_get(client, merchant_level="service_provider_l1")) == ["PCI-04", "PCI-05"]
    assert _codes(_get(client, merchant_level="SERVICE_PROVIDER_L2")) == ["PCI-06"]
    assert _codes(_get(client, status="fail")) == ["PCI-01", "PCI-02"]
    assert _codes(_get(client, status="warn")) == ["PCI-03", "PCI-04"]
    assert _codes(_get(client, status="pass")) == ["PCI-05", "PCI-06"]
    for v in ("1", "true", "yes"):
        d = _get(client, tokenized_only=v)
        assert _codes(d) == ["PCI-01", "PCI-03", "PCI-04", "PCI-05", "PCI-06"], v
        assert d["filters"]["tokenized_only"] is True
    for v in ("1", "true", "yes"):
        d = _get(client, asv_failing_only=v)
        assert _codes(d) == ["PCI-01"], v
        assert d["filters"]["asv_failing_only"] is True
    d = _get(client, cde_scope_tier="bogus", merchant_level="bogus", status="bogus", tokenized_only="0", asv_failing_only="no")
    assert d["summary"]["total_enclaves"] == 6
    assert d["filters"]["cde_scope_tier"] is None and d["filters"]["tokenized_only"] is None
    d = _get(client, status="pass", cde_scope_tier="token_vault_hsm")
    assert _codes(d) == ["PCI-05", "PCI-06"]
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/markdown")
    assert "PCI-05" in r.text and "PCI-06" in r.text and "PCI-01" not in r.text
    assert seen and seen[-1] == "compliance:read"


def test_exact_boundary_conditions(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _enc(c, "B-EXACT", segmentation_pentest_pct=98.0, last_segmentation_pentest_date=_ago(180))
        _enc(c, "B-SEG981", segmentation_pentest_pct=98.1)
        _enc(c, "B-SEG979", segmentation_pentest_pct=97.9)
        _enc(c, "B-SEG90", segmentation_pentest_pct=90.0)
        _enc(c, "B-SEG899", segmentation_pentest_pct=89.9)
        _enc(c, "B-AGE181", last_segmentation_pentest_date=_ago(181))
        _enc(c, "B-AGE365", last_segmentation_pentest_date=_ago(365))
        _enc(c, "B-AGE366", last_segmentation_pentest_date=_ago(366))
        _enc(c, "B-NODATE", last_segmentation_pentest_date=None)
        _enc(c, "B-BADDATE", last_segmentation_pentest_date="not-a-date")
    d = _get(TestClient(fastapi_app))
    x = _one(d, "B-EXACT")
    assert x["status"] == "pass" and x["gaps"] == [] and x["pentest_age_days"] == 180
    assert _one(d, "B-SEG981")["status"] == "pass" and _one(d, "B-SEG981")["gaps"] == []
    assert _one(d, "B-SEG979")["status"] == "warn" and _one(d, "B-SEG979")["gaps"] == ["cde_segmentation_pentest_partial"]
    assert _one(d, "B-SEG90")["status"] == "warn" and _one(d, "B-SEG90")["gaps"] == ["cde_segmentation_pentest_partial"]
    assert _one(d, "B-SEG899")["status"] == "fail" and "cde_segmentation_pentest_critical" in _one(d, "B-SEG899")["gaps"]
    assert _one(d, "B-AGE181")["status"] == "warn" and _one(d, "B-AGE181")["gaps"] == ["segmentation_pentest_aging"]
    assert _one(d, "B-AGE365")["status"] == "warn" and _one(d, "B-AGE365")["pentest_age_days"] == 365
    assert _one(d, "B-AGE366")["status"] == "fail" and "segmentation_pentest_overdue" in _one(d, "B-AGE366")["gaps"]
    assert _one(d, "B-NODATE")["status"] == "fail" and _one(d, "B-NODATE")["pentest_age_days"] is None
    assert "segmentation_pentest_overdue" in _one(d, "B-NODATE")["gaps"]
    assert _one(d, "B-BADDATE")["status"] == "fail" and _one(d, "B-BADDATE")["pentest_age_days"] is None


def test_gap_flags_for_pci_failures(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _enc(c, "G-OK")
        _enc(c, "G-TOK", pan_tokenization_enforced=0)
        _enc(c, "G-MFA", cde_mfa_all_access_enforced=0)
        _enc(c, "G-SCRIPT", script_integrity_643_enforced=0)
        _enc(c, "G-TAMPER", tamper_alert_1161_enforced=0)
        _enc(c, "G-ASV", asv_quarterly_scan_passed=0)
        _enc(c, "G-OPEN", asv_open_fail_findings=2)
        _enc(c, "G-SEG", segmentation_pentest_pct=50.0)
        _enc(c, "G-MIXED", script_integrity_643_enforced=0, segmentation_pentest_pct=94.0,
             last_segmentation_pentest_date=_ago(200))
    d = _get(TestClient(fastapi_app))
    assert _one(d, "G-OK")["status"] == "pass" and _one(d, "G-OK")["gaps"] == []
    for code, gap in (("G-TOK", "pan_tokenization_missing"), ("G-MFA", "cde_mfa_842_missing"),
                      ("G-SCRIPT", "payment_script_integrity_643_missing"), ("G-TAMPER", "tamper_alert_1161_missing"),
                      ("G-ASV", "asv_quarterly_scan_failed"), ("G-OPEN", "asv_open_fail_findings_present"),
                      ("G-SEG", "cde_segmentation_pentest_critical")):
        x = _one(d, code)
        assert x["status"] == "fail" and gap in x["gaps"], code
    mixed = _one(d, "G-MIXED")
    assert mixed["status"] == "fail"
    assert "payment_script_integrity_643_missing" in mixed["gaps"]
    assert "cde_segmentation_pentest_partial" in mixed["gaps"]
    assert "segmentation_pentest_aging" in mixed["gaps"]
    s = d["summary"]
    assert s["tokenization_missing_count"] == 1 and s["mfa_missing_count"] == 1
    assert s["script_integrity_missing_count"] == 2 and s["tamper_alert_missing_count"] == 1
    assert s["asv_failing_enclaves"] == 2 and s["total_asv_open_fail_findings"] == 2
    assert s["overall_status"] == "fail"
    client = TestClient(fastapi_app)
    assert "G-TOK" not in _codes(_get(client, tokenized_only="1"))
    assert "G-OK" in _codes(_get(client, tokenized_only="yes"))
    assert _codes(_get(client, asv_failing_only="true")) == ["G-ASV", "G-OPEN"]


def test_warn_only_overall_status(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _enc(c, "W-01", segmentation_pentest_pct=94.0)
        _enc(c, "W-02")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["overall_status"] == "warn"
    assert (d["summary"]["fail_count"], d["summary"]["warn_count"], d["summary"]["pass_count"]) == (0, 1, 1)


def test_multi_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _enc(c, "A-01", org_id=1)
        _enc(c, "A-02", org_id=1, asv_open_fail_findings=1)
        _enc(c, "B-01", org_id=2, pan_tokenization_enforced=0)
        _enc(c, "B-02", org_id=2)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["B-01", "B-02"]
    assert d["summary"]["total_enclaves"] == 2 and d["summary"]["total_asv_open_fail_findings"] == 0
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert "B-01" in r.text and "A-01" not in r.text and "A-02" not in r.text
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["A-01", "A-02"]
    assert d["summary"]["total_asv_open_fail_findings"] == 1


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-pci-dss-v4-cde-asv-tokenization-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Enterprise PCI DSS v4.0.1 CDE, Segmentation Pentest")
    assert "## Summary" in txt and "## Enclaves" in txt and "| Enclave | Name |" in txt
    assert "Enclaves audited: 6 (pass 2, warn 2, fail 2)" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "asv_open_fail_findings_present" in txt
    assert "## Crosswalk" in txt
    for cid in CROSSWALK:
        assert cid in txt


def test_openapi_spec_and_single_objects(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["summary"]["compliance_crosswalk"] == CROSSWALK
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    spec_src = (ROOT / "app/p4/apispec.py").read_text()
    assert spec_src.count("SINGLE_OBJECTS = ") == 1
    assert "pci-dss-v4-cde-asv-tokenization-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "pci-dss-v4-cde-asv-tokenization-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_2020_pci_v4_cde_enclaves_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/pci-dss-v4-cde-asv-tokenization-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
