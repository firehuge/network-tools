"""Tests for v13.40 CISA Secure Software Development Attestation (EO 14028 / OMB M-22-18 / M-23-16 / NIST SP 800-218 SSDF), SBOM/VEX & SLSA Provenance Supply-Chain Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1340_ssdf_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/ssdf-eo14028-sbom-attest-audit"
TABLE = "k_ssdf_eo14028_attestations"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "product_code", "product_name", "vendor_name", "software_tier", "cisa_form_signed",
    "attestation_expiry_date", "poam_extension_active", "sbom_format", "sbom_last_generated_date", "vex_published",
    "slsa_level", "release_signed_crypto", "open_cisa_kev_count", "build_env_isolated", "owner_name", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_products", "pass_count", "warn_count", "fail_count", "unsigned_attestation_count", "expired_attestation_count",
    "missing_sbom_count", "stale_sbom_count", "open_kev_total", "unisolated_build_count", "unsigned_release_count",
    "poam_extension_count", "avg_readiness_score",
)
CROSSWALK = [
    "EO14028-Sec4-Software-SupplyChain", "OMB-M-22-18-CISA-Attestation", "OMB-M-23-16-POAM-Extension",
    "NIST-SP-800-218-SSDF-v1.1", "CISA-SBOM-VEX-SLSA",
]
SEED_CODES = ["SSDF-01", "SSDF-02", "SSDF-03", "SSDF-04", "SSDF-05", "SSDF-06"]


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _shift(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_ssdf_eo14028_attest_table()
    c.execute("DELETE FROM k_ssdf_eo14028_attestations")


def _prod(c, code, name="Generic Software Product", **kw):
    row = dict(
        org_id=1, product_code=code, product_name=name, vendor_name="Example Vendor", software_tier="enterprise_saas",
        cisa_form_signed=1, attestation_expiry_date=_shift(200), poam_extension_active=0, sbom_format="cyclonedx",
        sbom_last_generated_date=_shift(-10), vex_published=1, slsa_level=3, release_signed_crypto=1,
        open_cisa_kev_count=0, build_env_isolated=1, owner_name="Example Product Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_ssdf_eo14028_attestations(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["products"] if p["product_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1340", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1340_ssdf_eo14028_demo(s, 1, {})
    mod.seed_1340_ssdf_eo14028_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_ssdf_eo14028_attestations ORDER BY product_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_ssdf_eo14028_attestations(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_migration_creates_table_and_schema_is_static():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(SSDF_ATTEST_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.SSDF_ATTEST_SCHEMA)
    scratch.executescript(kcontracts.SSDF_ATTEST_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_ssdf_eo14028_attestations)").fetchall()]
    scratch.execute("INSERT INTO k_ssdf_eo14028_attestations(org_id, product_code, product_name) VALUES(1, 'SSDF-X', 'A')")
    scratch.execute("INSERT INTO k_ssdf_eo14028_attestations(org_id, product_code, product_name) VALUES(2, 'SSDF-X', 'B')")
    dup = False
    try:
        scratch.execute("INSERT INTO k_ssdf_eo14028_attestations(org_id, product_code, product_name) VALUES(1, 'SSDF-X', 'C')")
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index("SSDF_ATTEST_SCHEMA = "):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block
    assert "{TABLE" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_ssdf_eo14028_attestations")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_products"] == 0 and s["avg_readiness_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("avg_readiness_score",))
    assert d["products"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_ssdf_eo14028_attestations)").fetchall()}
    assert cols == set(COLUMNS)


def test_seeded_demo_six_products(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    assert [r["product_code"] for r in rows] == SEED_CODES
    assert all(not str(r["product_code"]).startswith("RS-") for r in rows)
    d = _get(TestClient(fastapi_app))
    m = {x["product_code"]: x for x in d["products"]}
    assert d["summary"]["total_products"] == 6
    assert m["SSDF-01"]["status"] == "fail" and m["SSDF-02"]["status"] == "fail"
    assert m["SSDF-03"]["status"] == "warn" and m["SSDF-04"]["status"] == "warn"
    assert m["SSDF-05"]["status"] == "pass" and m["SSDF-06"]["status"] == "pass"
    s = d["summary"]
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["SSDF-01"]["product_name"] == "LegacyCase Claims Portal" and m["SSDF-01"]["vendor_name"] == "IronBridge Systems"
    assert m["SSDF-01"]["software_tier"] == "critical_federal" and m["SSDF-01"]["cisa_form_signed"] == 0
    assert m["SSDF-01"]["sbom_format"] == "none" and m["SSDF-01"]["open_cisa_kev_count"] == 3
    assert m["SSDF-01"]["slsa_level"] == 0 and m["SSDF-01"]["build_env_isolated"] == 0 and m["SSDF-01"]["score"] == 0
    assert m["SSDF-02"]["software_tier"] == "embedded_firmware" and m["SSDF-02"]["days_to_attestation_expiry"] == -20
    assert m["SSDF-02"]["sbom_format"] == "spdx" and m["SSDF-02"]["days_since_sbom"] == 180
    assert m["SSDF-02"]["open_cisa_kev_count"] == 1 and m["SSDF-02"]["release_signed_crypto"] == 0
    assert m["SSDF-03"]["vendor_name"] == "Meridian Financial Tech" and m["SSDF-03"]["days_since_sbom"] == 20
    assert m["SSDF-03"]["vex_published"] == 0 and m["SSDF-03"]["poam_extension_active"] == 1 and m["SSDF-03"]["score"] == 85
    assert m["SSDF-04"]["software_tier"] == "open_source_commercial" and m["SSDF-04"]["days_to_attestation_expiry"] == 30
    assert m["SSDF-04"]["days_since_sbom"] == 15 and m["SSDF-04"]["slsa_level"] == 1 and m["SSDF-04"]["score"] == 85
    assert m["SSDF-05"]["score"] == 100 and m["SSDF-05"]["days_to_attestation_expiry"] == 240 and m["SSDF-05"]["days_since_sbom"] == 10
    assert m["SSDF-06"]["score"] == 100 and m["SSDF-06"]["days_to_attestation_expiry"] == 300 and m["SSDF-06"]["days_since_sbom"] == 5
    assert s["unsigned_attestation_count"] == 1 and s["expired_attestation_count"] == 1
    assert s["missing_sbom_count"] == 1 and s["stale_sbom_count"] == 1
    assert s["open_kev_total"] == 4 and s["unisolated_build_count"] == 1
    assert s["unsigned_release_count"] == 2 and s["poam_extension_count"] == 1
    assert s["avg_readiness_score"] == round(sum(x["score"] for x in d["products"]) / 6, 1)
    main_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    main_src = main_src[main_src.index("def main(argv=None):"):]
    assert "seed_1340_ssdf_eo14028_demo(s, org, A)" in main_src
    assert main_src.index("seed_1320_itar_ear_export_demo(s, org, A)") < main_src.index("seed_1340_ssdf_eo14028_demo(s, org, A)")
    td.cleanup()


def test_scoring_attestation_sbom_and_kev_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prod(c, "P-OK")
        _prod(c, "P-UNSIGNED", cisa_form_signed=0)
        _prod(c, "P-EXP", attestation_expiry_date=_shift(-1))
        _prod(c, "P-SOON-0", attestation_expiry_date=_shift(0))
        _prod(c, "P-SOON-45", attestation_expiry_date=_shift(45))
        _prod(c, "P-SOON-OK", attestation_expiry_date=_shift(46))
        _prod(c, "P-KEV", open_cisa_kev_count=2)
        _prod(c, "P-NOSBOM", sbom_format="none", sbom_last_generated_date=None)
        _prod(c, "P-STALE", sbom_last_generated_date=_shift(-91))
        _prod(c, "P-SBOM-90", sbom_format="spdx", sbom_last_generated_date=_shift(-90))
        _prod(c, "P-SBOM-NODATE", sbom_last_generated_date=None)
    d = _get(TestClient(fastapi_app))
    ok = _one(d, "P-OK")
    assert ok["score"] == 100 and ok["status"] == "pass" and ok["findings"] == []
    x = _one(d, "P-UNSIGNED")
    assert _codes(d, "P-UNSIGNED") == {"cisa_self_attestation_unsigned": "critical"} and x["score"] == 70 and x["status"] == "fail"
    x = _one(d, "P-EXP")
    assert _codes(d, "P-EXP") == {"cisa_self_attestation_expired": "critical"} and x["score"] == 75 and x["status"] == "fail"
    assert x["days_to_attestation_expiry"] == -1 and x["attestation_expired"] is True
    for code, days in (("P-SOON-0", 0), ("P-SOON-45", 45)):
        x = _one(d, code)
        assert _codes(d, code) == {"cisa_self_attestation_expiring_soon": "medium"}
        assert x["score"] == 90 and x["status"] == "warn" and x["days_to_attestation_expiry"] == days
    assert _codes(d, "P-SOON-OK") == {}
    x = _one(d, "P-KEV")
    assert _codes(d, "P-KEV") == {"open_cisa_kev_in_release": "critical"} and x["score"] == 70 and x["status"] == "fail"
    x = _one(d, "P-NOSBOM")
    assert _codes(d, "P-NOSBOM") == {"sbom_missing": "critical"} and x["score"] == 75 and x["status"] == "fail"
    x = _one(d, "P-STALE")
    assert _codes(d, "P-STALE") == {"sbom_stale_over_90_days": "high"} and x["score"] == 85 and x["status"] == "warn"
    assert x["days_since_sbom"] == 91 and x["sbom_stale"] is True
    assert _codes(d, "P-SBOM-90") == {} and _one(d, "P-SBOM-90")["status"] == "pass"
    x = _one(d, "P-SBOM-NODATE")
    assert _codes(d, "P-SBOM-NODATE") == {"sbom_stale_over_90_days": "high"} and x["days_since_sbom"] is None


def test_scoring_build_signing_vex_slsa_poam_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prod(c, "P-BUILD", build_env_isolated=0)
        _prod(c, "P-RELSIG", release_signed_crypto=0)
        _prod(c, "P-VEX", vex_published=0)
        _prod(c, "P-SLSA0", slsa_level=0)
        _prod(c, "P-SLSA1", slsa_level=1)
        _prod(c, "P-SLSA2", slsa_level=2)
        _prod(c, "P-POAM", poam_extension_active=1)
        _prod(c, "P-LOW", build_env_isolated=0, release_signed_crypto=0, vex_published=0, slsa_level=1, poam_extension_active=1)
    d = _get(TestClient(fastapi_app))
    x = _one(d, "P-BUILD")
    assert _codes(d, "P-BUILD") == {"build_env_not_isolated": "high"} and x["score"] == 80 and x["status"] == "warn"
    x = _one(d, "P-RELSIG")
    assert _codes(d, "P-RELSIG") == {"release_signing_absent": "high"} and x["score"] == 85 and x["status"] == "warn"
    x = _one(d, "P-VEX")
    assert _codes(d, "P-VEX") == {"vex_statement_missing": "medium"} and x["score"] == 90 and x["status"] == "warn"
    x = _one(d, "P-SLSA0")
    assert _codes(d, "P-SLSA0") == {"slsa_provenance_absent": "high"} and x["score"] == 85 and x["status"] == "warn"
    x = _one(d, "P-SLSA1")
    assert _codes(d, "P-SLSA1") == {"slsa_provenance_level_1": "medium"} and x["score"] == 95 and x["status"] == "warn"
    assert _codes(d, "P-SLSA2") == {} and _one(d, "P-SLSA2")["status"] == "pass"
    x = _one(d, "P-POAM")
    assert _codes(d, "P-POAM") == {"poam_extension_active": "medium"} and x["score"] == 95 and x["status"] == "warn"
    x = _one(d, "P-LOW")
    assert x["score"] == 100 - 20 - 15 - 10 - 5 - 5 and x["score"] == 45
    assert x["status"] == "fail" and x["critical_findings"] == 0
    for p in d["products"]:
        assert p["score"] == max(0, 100 - sum(f["penalty"] for f in p["findings"]))
        assert 0 <= p["score"] <= 100
        for f in p["findings"]:
            assert f["crosswalk_id"] in CROSSWALK


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()[2].cleanup()
    client = TestClient(fastapi_app)
    d = _get(client, software_tier="Critical-Federal")
    assert d["filters"]["software_tier"] == "critical_federal"
    assert sorted(x["product_code"] for x in d["products"]) == ["SSDF-01", "SSDF-05"]
    d = _get(client, software_tier="enterprise saas")
    assert sorted(x["product_code"] for x in d["products"]) == ["SSDF-03", "SSDF-06"]
    d = _get(client, software_tier="embedded_firmware")
    assert [x["product_code"] for x in d["products"]] == ["SSDF-02"]
    d = _get(client, software_tier="open_source_commercial")
    assert [x["product_code"] for x in d["products"]] == ["SSDF-04"]
    for st, codes in (("FAIL", ["SSDF-01", "SSDF-02"]), ("warn", ["SSDF-03", "SSDF-04"]), ("pass", ["SSDF-05", "SSDF-06"])):
        d = _get(client, status=st)
        assert sorted(x["product_code"] for x in d["products"]) == codes
    d = _get(client, sbom_format="CycloneDX")
    assert d["filters"]["sbom_format"] == "cyclonedx"
    assert sorted(x["product_code"] for x in d["products"]) == ["SSDF-03", "SSDF-05", "SSDF-06"]
    d = _get(client, sbom_format="spdx")
    assert sorted(x["product_code"] for x in d["products"]) == ["SSDF-02", "SSDF-04"]
    d = _get(client, sbom_format="none")
    assert [x["product_code"] for x in d["products"]] == ["SSDF-01"]
    d = _get(client, cisa_form_signed="false")
    assert d["filters"]["cisa_form_signed"] is False
    assert [x["product_code"] for x in d["products"]] == ["SSDF-01"]
    d = _get(client, cisa_form_signed="true")
    assert d["summary"]["total_products"] == 5
    d = _get(client, has_open_kev="true")
    assert d["filters"]["has_open_kev"] is True
    assert sorted(x["product_code"] for x in d["products"]) == ["SSDF-01", "SSDF-02"]
    d = _get(client, has_open_kev="false")
    assert sorted(x["product_code"] for x in d["products"]) == ["SSDF-03", "SSDF-04", "SSDF-05", "SSDF-06"]
    d = _get(client, q="gridpulse")
    assert [x["product_code"] for x in d["products"]] == ["SSDF-02"]
    d = _get(client, q="MESHPROXY")
    assert [x["product_code"] for x in d["products"]] == ["SSDF-04"]
    d = _get(client, q="supply chain security")
    assert [x["product_code"] for x in d["products"]] == ["SSDF-06"]
    d = _get(client, q="ssdf-0")
    assert d["summary"]["total_products"] == 6
    d = _get(client, software_tier="bogus", status="bogus", sbom_format="bogus", cisa_form_signed="maybe")
    assert d["summary"]["total_products"] == 6
    d = _get(client, software_tier="critical_federal", status="pass")
    assert [x["product_code"] for x in d["products"]] == ["SSDF-05"]


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()[2].cleanup()
    client = TestClient(fastapi_app)
    for fmt in ("md", "markdown"):
        r = client.get(URL, params={"format": fmt})
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/markdown")
        body = r.text
        assert body.startswith("# Executive CISA Secure Software Development Attestation")
        for h in ("## Summary", "## Products", "## Findings", "## Crosswalk"):
            assert h in body
        for code in SEED_CODES:
            assert code in body
        assert "cisa_self_attestation_unsigned" in body
        assert "sbom_missing" in body
        assert "cisa_self_attestation_expired" in body
        assert "poam_extension_active" in body
        for cid in CROSSWALK:
            assert cid in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert "SSDF-05" in r.text and "SSDF-01" not in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def test_table_recreation_after_drop(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prod(c, "P-01")
        c.execute("DROP TABLE k_ssdf_eo14028_attestations")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["total_products"] == 0
    kcontracts.ensure_ssdf_eo14028_attest_table()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_ssdf_eo14028_attestations)").fetchall()}
    assert cols == set(COLUMNS)


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("SSDF_ATTEST_SCHEMA = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1340_ssdf_eo14028_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if "contracts/ssdf-eo14028-sbom-attest-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1340_ssdf_eo14028_sbom_attest_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "ssdf-eo14028-sbom-attest-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "ssdf-eo14028-sbom-attest-audit" in (ROOT / "docs/api/README.md").read_text()
