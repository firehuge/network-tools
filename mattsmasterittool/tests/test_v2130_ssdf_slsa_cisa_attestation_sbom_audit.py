"""Tests for v21.30 Enterprise NIST SP 800-218 SSDF / EO 14028 / CISA Software Self-Attestation, SLSA Level-3 Provenance, CycloneDX/SPDX SBOM & Signed Release-Artifact Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2130_ssdf_slsa_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/ssdf-slsa-cisa-attestation-sbom-audit"
TABLE = "k_ssdf_slsa_software_releases"
BANNED = "c" + "ov"
MARKER = "# ---------------- v21.30 enterprise NIST SP 800-218 SSDF / EO 14028 / CISA software"
COLUMNS = (
    "id", "org_id", "release_code", "product_name", "slsa_build_level", "sbom_format", "artifact_count",
    "cisa_self_attestation_signed", "ed25519_or_sigstore_signed", "hermetic_ephemeral_build", "vex_triage_current",
    "open_kev_in_sbom_count", "open_critical_osv_cves", "ssdf_practices_verified_pct",
    "last_attestation_date", "release_owner", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_releases", "total_artifacts", "pass_count", "warn_count", "fail_count", "below_slsa_l2_count",
    "missing_sbom_count", "unsigned_attestation_count", "unsigned_release_count", "non_hermetic_build_count",
    "releases_with_kev", "total_open_kev_in_sbom", "total_open_critical_osv_cves", "avg_ssdf_verified_pct",
    "overall_status", "compliance_crosswalk",
)
CROSSWALK = [
    "NIST-SP-800-218-SSDF", "EO-14028-SEC4-SBOM", "OMB-M-22-18-ATTEST", "OMB-M-23-16-POAM",
    "SLSA-V1.0-L3", "CYCLONEDX-1.5-1.6", "SPDX-2.3", "CISA-VEX-2023",
]
SEED_CODES = ["SSD-01", "SSD-02", "SSD-03", "SSD-04", "SSD-05", "SSD-06"]
LEVELS = {"slsa_l0", "slsa_l1", "slsa_l2", "slsa_l3"}
BOOLS = ("cisa_self_attestation_signed", "ed25519_or_sigstore_signed", "hermetic_ephemeral_build", "vex_triage_current")

INSERT_SQL = (
    "INSERT INTO k_ssdf_slsa_software_releases(org_id, release_code, product_name, slsa_build_level, sbom_format, "
    "artifact_count, cisa_self_attestation_signed, ed25519_or_sigstore_signed, hermetic_ephemeral_build, "
    "vex_triage_current, open_kev_in_sbom_count, open_critical_osv_cves, "
    "ssdf_practices_verified_pct, last_attestation_date, release_owner, notes) "
    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
)
INSERT_COLS = (
    "org_id", "release_code", "product_name", "slsa_build_level", "sbom_format", "artifact_count",
    "cisa_self_attestation_signed", "ed25519_or_sigstore_signed", "hermetic_ephemeral_build",
    "vex_triage_current", "open_kev_in_sbom_count", "open_critical_osv_cves",
    "ssdf_practices_verified_pct", "last_attestation_date", "release_owner", "notes",
)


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
    kcontracts.ensure_ssdf_slsa_software_releases_table()
    c.execute("DELETE FROM k_ssdf_slsa_software_releases")


def _rel(c, code, name="Generic Software Release", **kw):
    row = dict(
        org_id=1, release_code=code, product_name=name, slsa_build_level="slsa_l3", sbom_format="cyclonedx_1_6",
        artifact_count=10, cisa_self_attestation_signed=1, ed25519_or_sigstore_signed=1, hermetic_ephemeral_build=1,
        vex_triage_current=1, open_kev_in_sbom_count=0, open_critical_osv_cves=0,
        ssdf_practices_verified_pct=100.0, last_attestation_date=_ago(10), release_owner="Platform Engineering", notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(z for z in d["releases"] if z["release_code"] == code)


def _codes(d):
    return [x["release_code"] for x in d["releases"]]


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2130_ssdf_slsa", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_2130_ssdf_slsa_software_releases_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_ssdf_slsa_software_releases ORDER BY release_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            c.execute(INSERT_SQL, tuple(r[k] for k in INSERT_COLS))
    return mod, rows, td


def test_auth_scope_and_schema_in_migrate(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code in (401, 403)
    seen = _auth(monkeypatch)
    _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "ensure_ssdf_slsa_software_releases_table()" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.SSDF_SLSA_SOFTWARE_RELEASES_SCHEMA)
    scratch.executescript(kcontracts.SSDF_SLSA_SOFTWARE_RELEASES_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_ssdf_slsa_software_releases)").fetchall()]
    scratch.execute("INSERT INTO k_ssdf_slsa_software_releases(org_id, release_code, product_name, slsa_build_level, sbom_format) VALUES(1, 'U-1', 'Unique One', 'slsa_l3', 'spdx_2_3')")
    scratch.execute("INSERT INTO k_ssdf_slsa_software_releases(org_id, release_code, product_name, slsa_build_level, sbom_format) VALUES(2, 'U-1', 'Other Org', 'slsa_l3', 'spdx_2_3')")
    try:
        scratch.execute("INSERT INTO k_ssdf_slsa_software_releases(org_id, release_code, product_name, slsa_build_level, sbom_format) VALUES(1, 'U-1', 'Unique Two', 'slsa_l3', 'spdx_2_3')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    defaults = scratch.execute("SELECT artifact_count, cisa_self_attestation_signed, ssdf_practices_verified_pct, release_owner, notes FROM k_ssdf_slsa_software_releases WHERE org_id=1").fetchone()
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    assert tuple(defaults) == (0, 0, 0.0, "", "")
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert 'authenticate(request, "compliance:read")' in block
    assert "contracts:read" not in block
    assert "date.today()" in block and "utcnow" not in block


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_ssdf_slsa_software_releases_table()
        c.execute("DROP TABLE IF EXISTS k_ssdf_slsa_software_releases")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_releases"] == 0 and s["overall_status"] == "pass"
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("overall_status", "compliance_crosswalk"))
    assert s["compliance_crosswalk"] == CROSSWALK
    assert d["releases"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_ssdf_slsa_software_releases)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Releases audited: 0" in r.text


def test_seeded_demo_idempotent_and_verdicts(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows(runs=3)
    with td:
        assert [r["release_code"] for r in rows] == SEED_CODES
        assert {r["slsa_build_level"] for r in rows} == LEVELS
        main_src = inspect.getsource(mod.main)
        assert "seed_2130_ssdf_slsa_software_releases_demo(s, org, A)" in main_src
        assert main_src.index("seed_2100_ot_ics_purdue_zones_demo(s, org, A)") < main_src.index("seed_2130_ssdf_slsa_software_releases_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["release_code"]: x for x in d["releases"]}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_releases"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    z1 = m["SSD-01"]
    assert z1["status"] == "fail" and z1["slsa_build_level"] == "slsa_l0"
    assert z1["sbom_format"] == "missing_sbom" and z1["cisa_self_attestation_signed"] == 0 and z1["open_kev_in_sbom_count"] == 2
    for g in ("slsa_provenance_below_l2", "sbom_artifact_missing", "cisa_m2218_attestation_unsigned", "cisa_kev_present_in_sbom"):
        assert g in z1["gaps"], g
    z2 = m["SSD-02"]
    assert z2["status"] == "fail" and z2["slsa_build_level"] == "slsa_l1"
    assert z2["ed25519_or_sigstore_signed"] == 0 and z2["hermetic_ephemeral_build"] == 0
    assert z2["attest_age_days"] == 400 and z2["ssdf_practices_verified_pct"] == 78.0
    for g in ("slsa_provenance_below_l2", "release_signature_missing", "build_env_not_hermetic", "cisa_attestation_expired", "ssdf_practices_critical"):
        assert g in z2["gaps"], g
    z3 = m["SSD-03"]
    assert z3["status"] == "warn" and z3["slsa_build_level"] == "slsa_l2"
    assert z3["vex_triage_current"] == 0 and z3["open_critical_osv_cves"] == 3 and z3["ssdf_practices_verified_pct"] == 91.0
    assert z3["gaps"] == ["slsa_below_l3_target", "ssdf_practices_partial", "vex_triage_stale", "critical_osv_cves_open"]
    z4 = m["SSD-04"]
    assert z4["status"] == "warn" and z4["slsa_build_level"] == "slsa_l3"
    assert z4["attest_age_days"] == 345 and z4["gaps"] == ["cisa_attestation_expiring"]
    z5 = m["SSD-05"]
    assert z5["status"] == "pass" and z5["slsa_build_level"] == "slsa_l3" and z5["sbom_format"] == "cyclonedx_1_6"
    assert z5["ssdf_practices_verified_pct"] == 100.0 and z5["attest_age_days"] == 20 and z5["gaps"] == []
    z6 = m["SSD-06"]
    assert z6["status"] == "pass" and z6["slsa_build_level"] == "slsa_l3" and z6["sbom_format"] == "spdx_2_3"
    assert z6["ssdf_practices_verified_pct"] == 95.0 and z6["attest_age_days"] == 330 and z6["gaps"] == []
    assert all(z6[k] == 1 for k in BOOLS)
    assert z6["open_kev_in_sbom_count"] == 0 and z6["open_critical_osv_cves"] == 0
    assert s["overall_status"] == "fail"
    assert s["total_artifacts"] == sum(r["artifact_count"] for r in rows)
    assert s["below_slsa_l2_count"] == 2 and s["missing_sbom_count"] == 1
    assert s["unsigned_attestation_count"] == 1 and s["unsigned_release_count"] == 1
    assert s["non_hermetic_build_count"] == 1
    assert s["releases_with_kev"] == 1 and s["total_open_kev_in_sbom"] == 2
    assert s["total_open_critical_osv_cves"] == 3
    exp = round(sum(r["ssdf_practices_verified_pct"] for r in rows) / 6, 1)
    assert s["avg_ssdf_verified_pct"] == exp
    assert d["as_of_date"] == dt.date.today().isoformat()

    mod2 = _load_seed()
    with tempfile.TemporaryDirectory() as t2:
        db = os.path.join(t2, "demo.db")
        sqlite3.connect(db).close()
        sd = mod2.Seeder(db)
        mod2.seed_2130_ssdf_slsa_software_releases_demo(sd, 1, {})
        first = [tuple(r) for r in sd.db.execute("SELECT * FROM k_ssdf_slsa_software_releases ORDER BY release_code").fetchall()]
        mod2.seed_2130_ssdf_slsa_software_releases_demo(sd, 1, {})
        mod2.seed_2130_ssdf_slsa_software_releases_demo(sd, 1, {})
        again = [tuple(r) for r in sd.db.execute("SELECT * FROM k_ssdf_slsa_software_releases ORDER BY release_code").fetchall()]
        sd.db.close()
    assert len(first) == 6 and first == again


def test_all_seven_filters(monkeypatch):
    seen = _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    assert _codes(_get(client, slsa_build_level="slsa_l0")) == ["SSD-01"]
    assert _codes(_get(client, slsa_build_level="SLSA_L1")) == ["SSD-02"]
    assert _codes(_get(client, slsa_build_level="slsa_l2")) == ["SSD-03"]
    assert _codes(_get(client, slsa_build_level="slsa_l3")) == ["SSD-04", "SSD-05", "SSD-06"]
    sboms = {}
    for r in rows:
        sboms.setdefault(r["sbom_format"], []).append(r["release_code"])
    for sbom, codes in sboms.items():
        assert _codes(_get(client, sbom_format=sbom)) == sorted(codes), sbom
    assert _codes(_get(client, sbom_format="MISSING_SBOM")) == ["SSD-01"]
    assert _codes(_get(client, status="fail")) == ["SSD-01", "SSD-02"]
    assert _codes(_get(client, status="warn")) == ["SSD-03", "SSD-04"]
    assert _codes(_get(client, status="pass")) == ["SSD-05", "SSD-06"]
    signed = sorted(r["release_code"] for r in rows if r["ed25519_or_sigstore_signed"] == 1)
    for v in ("1", "true", "yes"):
        d = _get(client, signed_only=v)
        assert _codes(d) == signed, v
        assert "SSD-02" not in _codes(d)
        assert d["filters"]["signed_only"] is True
    for v in ("1", "true", "yes"):
        d = _get(client, kev_in_sbom_only=v)
        assert _codes(d) == ["SSD-01"], v
        assert d["filters"]["kev_in_sbom_only"] is True
    attested = sorted(r["release_code"] for r in rows if r["cisa_self_attestation_signed"] == 1)
    for v in ("1", "true", "yes"):
        d = _get(client, attested_only=v)
        assert _codes(d) == attested, v
        assert "SSD-01" not in _codes(d)
        assert d["filters"]["attested_only"] is True
    d = _get(client, slsa_build_level="bogus", sbom_format="bogus", status="bogus",
             signed_only="0", kev_in_sbom_only="no", attested_only="false")
    assert d["summary"]["total_releases"] == 6
    assert d["filters"]["slsa_build_level"] is None and d["filters"]["signed_only"] is None
    d = _get(client, status="pass", slsa_build_level="slsa_l3", sbom_format="spdx_2_3")
    assert _codes(d) == ["SSD-06"]
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/markdown")
    assert "SSD-05" in r.text and "SSD-06" in r.text and "SSD-01" not in r.text
    r = client.get(URL, params={"format": "json"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
    assert seen and seen[-1] == "compliance:read"


def test_exact_boundary_conditions(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _rel(c, "B-EXACT", sbom_format="spdx_2_3", ssdf_practices_verified_pct=95.0, last_attestation_date=_ago(330))
        _rel(c, "B-PCT949", ssdf_practices_verified_pct=94.9)
        _rel(c, "B-PCT85", ssdf_practices_verified_pct=85.0)
        _rel(c, "B-PCT849", ssdf_practices_verified_pct=84.9)
        _rel(c, "B-AGE331", last_attestation_date=_ago(331))
        _rel(c, "B-AGE365", last_attestation_date=_ago(365))
        _rel(c, "B-AGE366", last_attestation_date=_ago(366))
        _rel(c, "B-NODATE", last_attestation_date=None)
        _rel(c, "B-BADDATE", last_attestation_date="not-a-date")
        _rel(c, "B-L2", slsa_build_level="slsa_l2")
    d = _get(TestClient(fastapi_app))
    x = _one(d, "B-EXACT")
    assert x["status"] == "pass" and x["gaps"] == [] and x["ssdf_practices_verified_pct"] == 95.0
    assert x["slsa_build_level"] == "slsa_l3" and x["sbom_format"] != "missing_sbom"
    assert x["attest_age_days"] == 330 and all(x[k] == 1 for k in BOOLS)
    assert x["open_kev_in_sbom_count"] == 0 and x["open_critical_osv_cves"] == 0
    assert _one(d, "B-PCT949")["status"] == "warn" and _one(d, "B-PCT949")["gaps"] == ["ssdf_practices_partial"]
    assert _one(d, "B-PCT85")["status"] == "warn" and _one(d, "B-PCT85")["gaps"] == ["ssdf_practices_partial"]
    assert _one(d, "B-PCT849")["status"] == "fail" and _one(d, "B-PCT849")["gaps"] == ["ssdf_practices_critical"]
    assert _one(d, "B-AGE331")["status"] == "warn" and _one(d, "B-AGE331")["gaps"] == ["cisa_attestation_expiring"]
    assert _one(d, "B-AGE365")["status"] == "warn" and _one(d, "B-AGE365")["attest_age_days"] == 365
    assert _one(d, "B-AGE365")["gaps"] == ["cisa_attestation_expiring"]
    assert _one(d, "B-AGE366")["status"] == "fail" and "cisa_attestation_expired" in _one(d, "B-AGE366")["gaps"]
    assert _one(d, "B-NODATE")["status"] == "fail" and _one(d, "B-NODATE")["attest_age_days"] is None
    assert "cisa_attestation_expired" in _one(d, "B-NODATE")["gaps"]
    assert _one(d, "B-BADDATE")["status"] == "fail" and _one(d, "B-BADDATE")["attest_age_days"] is None
    assert _one(d, "B-L2")["status"] == "warn" and _one(d, "B-L2")["gaps"] == ["slsa_below_l3_target"]


def test_gap_flags_for_ssdf_slsa_failures(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _rel(c, "G-OK")
        _rel(c, "G-L0", slsa_build_level="slsa_l0")
        _rel(c, "G-L1", slsa_build_level="slsa_l1")
        _rel(c, "G-SBOM", sbom_format="missing_sbom")
        _rel(c, "G-ATT", cisa_self_attestation_signed=0)
        _rel(c, "G-SIG", ed25519_or_sigstore_signed=0)
        _rel(c, "G-HERM", hermetic_ephemeral_build=0)
        _rel(c, "G-KEV", open_kev_in_sbom_count=2)
        _rel(c, "G-PCT", ssdf_practices_verified_pct=50.0)
        _rel(c, "G-AGE", last_attestation_date=_ago(400))
        _rel(c, "G-VEX", vex_triage_current=0)
        _rel(c, "G-OSV", open_critical_osv_cves=3)
        _rel(c, "G-MIXED", cisa_self_attestation_signed=0, ssdf_practices_verified_pct=90.0,
             last_attestation_date=_ago(340), open_critical_osv_cves=1, vex_triage_current=0)
    d = _get(TestClient(fastapi_app))
    assert _one(d, "G-OK")["status"] == "pass" and _one(d, "G-OK")["gaps"] == []
    for code, gap in (("G-L0", "slsa_provenance_below_l2"), ("G-L1", "slsa_provenance_below_l2"),
                      ("G-SBOM", "sbom_artifact_missing"), ("G-ATT", "cisa_m2218_attestation_unsigned"),
                      ("G-SIG", "release_signature_missing"), ("G-HERM", "build_env_not_hermetic"),
                      ("G-KEV", "cisa_kev_present_in_sbom"), ("G-PCT", "ssdf_practices_critical"),
                      ("G-AGE", "cisa_attestation_expired")):
        x = _one(d, code)
        assert x["status"] == "fail" and gap in x["gaps"], code
    vex = _one(d, "G-VEX")
    assert vex["status"] == "warn" and vex["gaps"] == ["vex_triage_stale"]
    osv = _one(d, "G-OSV")
    assert osv["status"] == "warn" and osv["gaps"] == ["critical_osv_cves_open"]
    mixed = _one(d, "G-MIXED")
    assert mixed["status"] == "fail"
    assert "cisa_m2218_attestation_unsigned" in mixed["gaps"]
    assert "ssdf_practices_partial" in mixed["gaps"]
    assert "cisa_attestation_expiring" in mixed["gaps"]
    assert "critical_osv_cves_open" in mixed["gaps"]
    assert "vex_triage_stale" in mixed["gaps"]
    s = d["summary"]
    assert s["below_slsa_l2_count"] == 2 and s["missing_sbom_count"] == 1
    assert s["unsigned_attestation_count"] == 2 and s["unsigned_release_count"] == 1
    assert s["non_hermetic_build_count"] == 1
    assert s["releases_with_kev"] == 1 and s["total_open_kev_in_sbom"] == 2
    assert s["total_open_critical_osv_cves"] == 4
    assert s["total_artifacts"] == 130
    assert s["overall_status"] == "fail"
    client = TestClient(fastapi_app)
    assert "G-SIG" not in _codes(_get(client, signed_only="1"))
    assert "G-KEV" in _codes(_get(client, kev_in_sbom_only="yes"))
    assert "G-OK" not in _codes(_get(client, kev_in_sbom_only="true"))
    assert "G-ATT" not in _codes(_get(client, attested_only="1"))
    assert "G-MIXED" not in _codes(_get(client, attested_only="yes"))


def test_warn_only_overall_status(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _rel(c, "W-01", open_critical_osv_cves=1)
        _rel(c, "W-02")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["overall_status"] == "warn"
    assert (d["summary"]["fail_count"], d["summary"]["warn_count"], d["summary"]["pass_count"]) == (0, 1, 1)


def test_multi_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _rel(c, "A-01", org_id=1)
        _rel(c, "A-02", org_id=1, open_kev_in_sbom_count=1)
        _rel(c, "B-01", org_id=2, ed25519_or_sigstore_signed=0)
        _rel(c, "B-02", org_id=2)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["B-01", "B-02"]
    assert d["summary"]["total_releases"] == 2 and d["summary"]["releases_with_kev"] == 0
    assert d["summary"]["unsigned_release_count"] == 1
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert "B-01" in r.text and "A-01" not in r.text and "A-02" not in r.text
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["A-01", "A-02"]
    assert d["summary"]["releases_with_kev"] == 1


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-ssdf-slsa-cisa-attestation-sbom-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Enterprise NIST SP 800-218 SSDF / EO 14028 / CISA Software Self-Attestation")
    assert "## Summary" in txt and "## Releases" in txt and "| Release | Product |" in txt
    assert "Releases audited: 6 (pass 2, warn 2, fail 2)" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "sbom_artifact_missing" in txt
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
    assert "ssdf-slsa-cisa-attestation-sbom-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "ssdf-slsa-cisa-attestation-sbom-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_2130_ssdf_slsa_software_releases_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/ssdf-slsa-cisa-attestation-sbom-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
