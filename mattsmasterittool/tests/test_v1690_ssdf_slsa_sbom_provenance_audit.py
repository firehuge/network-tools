"""Tests for v16.90 Software Supply-Chain SBOM, SLSA v1.0 Provenance, Dependency-Pinning & OMB M-22-18 / NIST SP 800-218 SSDF Release-Pipeline Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1690_ssdf_slsa_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/ssdf-slsa-sbom-provenance-audit"
TABLE = "k_ssdf_slsa_release_pipelines"
BANNED = "c" + "ov"
MARKER = "# ---------------- v16.90 software supply-chain SBOM"
COLUMNS = (
    "id", "org_id", "pipeline_code", "pipeline_name", "release_tier", "sbom_cyclonedx_spdx_archived",
    "slsa_level", "artifact_signing_enforced", "deps_hash_pinned", "open_crit_high_sca_cves",
    "ssdf_attestation_date", "ci_secrets_sast_blocking", "release_owner", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_pipelines", "pass_count", "warn_count", "fail_count", "open_sca_pipelines_count",
    "total_open_crit_high_sca_cves", "signing_gap_count", "slsa_below_l2_count", "sbom_gap_count",
    "deps_pin_gap_count", "attestation_overdue_count", "ci_gate_gap_count", "avg_ssdf_score",
)
CROSSWALK = [
    "EO-14028-Sec4-SupplyChain", "OMB-M-22-18-SSDF", "NIST-SP-800-218-SSDF",
    "SLSA-v1-0-Provenance", "NTIA-CycloneDX-SPDX-SBOM", "CISA-Secure-by-Design",
]
SEED_CODES = ["SSDF-01", "SSDF-02", "SSDF-03", "SSDF-04", "SSDF-05", "SSDF-06"]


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
    kcontracts.ensure_ssdf_slsa_release_pipelines_table()
    c.execute("DELETE FROM k_ssdf_slsa_release_pipelines")


def _pipeline(c, code, name="Generic Release Pipeline", **kw):
    row = dict(
        org_id=1, pipeline_code=code, pipeline_name=name, release_tier="internal_platform",
        sbom_cyclonedx_spdx_archived=1, slsa_level=3, artifact_signing_enforced=1, deps_hash_pinned=1,
        open_crit_high_sca_cves=0, ssdf_attestation_date=_ago(30), ci_secrets_sast_blocking=1,
        release_owner="Example Release Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_ssdf_slsa_release_pipelines(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["pipelines"] if p["pipeline_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _penalties(d, code):
    return {f["code"]: f["penalty"] for f in _one(d, code)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1690", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1690_ssdf_slsa_sbom_demo(s, 1, {})
    mod.seed_1690_ssdf_slsa_sbom_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_ssdf_slsa_release_pipelines ORDER BY pipeline_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_ssdf_slsa_release_pipelines(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_table_created_in_migrate_idempotently_and_static_sql():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(SSDF_SLSA_RELEASE_PIPELINES_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.SSDF_SLSA_RELEASE_PIPELINES_SCHEMA)
    scratch.executescript(kcontracts.SSDF_SLSA_RELEASE_PIPELINES_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_ssdf_slsa_release_pipelines)").fetchall()]
    scratch.execute("INSERT INTO k_ssdf_slsa_release_pipelines(org_id, pipeline_code, pipeline_name) VALUES(1, 'U-1', 'Unique One')")
    scratch.execute("INSERT INTO k_ssdf_slsa_release_pipelines(org_id, pipeline_code, pipeline_name) VALUES(2, 'U-1', 'Other Org')")
    try:
        scratch.execute("INSERT INTO k_ssdf_slsa_release_pipelines(org_id, pipeline_code, pipeline_name) VALUES(1, 'U-1', 'Unique Two')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert "{TABLE" not in block and "{table" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_ssdf_slsa_release_pipelines_table()
        c.execute("DROP TABLE IF EXISTS k_ssdf_slsa_release_pipelines")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_pipelines"] == 0 and s["avg_ssdf_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "avg_ssdf_score")
    assert d["pipelines"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_ssdf_slsa_release_pipelines)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Release pipelines audited: 0" in r.text
    d = _get(TestClient(fastapi_app), status="bogus", release_tier="bogus", sbom_cyclonedx_spdx_archived="maybe")
    assert d["filters"] == {"release_tier": None, "status": None, "sbom_cyclonedx_spdx_archived": None,
                            "artifact_signing_enforced": None, "has_open_sca_cves": None, "q": None}
    assert d["summary"]["total_pipelines"] == 0


def test_seeded_demo_six_pipelines(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        assert [r["pipeline_code"] for r in rows] == SEED_CODES
        assert len(rows) == 6
        assert all(not str(r["pipeline_code"]).startswith("RS-") for r in rows)
        main_src = inspect.getsource(mod.main)
        assert "seed_1690_ssdf_slsa_sbom_demo(s, org, A)" in main_src
        assert main_src.index("seed_1660_privacy_dsar_breach_demo(s, org, A)") < main_src.index("seed_1690_ssdf_slsa_sbom_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["pipeline_code"]: x for x in d["pipelines"]}
    s = d["summary"]
    assert s["total_pipelines"] == 6
    # SSDF-04 carries three non-critical findings (-20 SBOM, -15 attestation, -10 CI gate) = score 55,
    # which the stated status rule (fail when score < 60) grades as fail.
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (3, 1, 2)
    assert m["SSDF-01"]["status"] == "fail" and m["SSDF-02"]["status"] == "fail"
    assert m["SSDF-03"]["status"] == "warn" and m["SSDF-04"]["status"] == "fail"
    assert m["SSDF-05"]["status"] == "pass" and m["SSDF-06"]["status"] == "pass"

    e1 = m["SSDF-01"]
    assert e1["pipeline_name"] == "Legacy Monolith Installer Pipeline" and e1["release_tier"] == "internal_platform"
    assert e1["open_crit_high_sca_cves"] == 4 and e1["slsa_level"] == 0
    assert e1["days_since_ssdf_attestation"] == 500
    assert e1["sbom_cyclonedx_spdx_archived"] == 0 and e1["artifact_signing_enforced"] == 0
    assert e1["deps_hash_pinned"] == 0 and e1["ci_secrets_sast_blocking"] == 0
    assert e1["score"] == 0
    assert _codes(d, "SSDF-01") == {
        "ssdf_open_crit_high_sca_cves": "critical",
        "ssdf_artifact_signing_disabled": "critical",
        "ssdf_slsa_level_0_no_provenance": "critical",
        "ssdf_sbom_missing_from_archive": "high",
        "ssdf_deps_not_hash_pinned": "high",
        "ssdf_attestation_overdue_365d": "high",
        "ssdf_ci_secrets_sast_not_blocking": "medium",
    }
    assert _penalties(d, "SSDF-01") == {
        "ssdf_open_crit_high_sca_cves": 35,
        "ssdf_artifact_signing_disabled": 30,
        "ssdf_slsa_level_0_no_provenance": 25,
        "ssdf_sbom_missing_from_archive": 20,
        "ssdf_deps_not_hash_pinned": 15,
        "ssdf_attestation_overdue_365d": 15,
        "ssdf_ci_secrets_sast_not_blocking": 10,
    }

    e2 = m["SSDF-02"]
    assert e2["pipeline_name"] == "Edge Sensor Firmware Build" and e2["release_tier"] == "embedded_firmware"
    assert e2["open_crit_high_sca_cves"] == 1 and e2["slsa_level"] == 1 and e2["days_since_ssdf_attestation"] == 180
    assert e2["score"] == 20
    assert _codes(d, "SSDF-02") == {
        "ssdf_open_crit_high_sca_cves": "critical",
        "ssdf_artifact_signing_disabled": "critical",
        "ssdf_slsa_below_level_2": "high",
    }

    e3 = m["SSDF-03"]
    assert e3["pipeline_name"] == "Commercial Analytics Microservices" and e3["release_tier"] == "commercial_saas"
    assert e3["slsa_level"] == 1 and e3["deps_hash_pinned"] == 0 and e3["days_since_ssdf_attestation"] == 200
    assert e3["score"] == 70
    assert _codes(d, "SSDF-03") == {
        "ssdf_slsa_below_level_2": "high",
        "ssdf_deps_not_hash_pinned": "high",
    }

    e4 = m["SSDF-04"]
    assert e4["pipeline_name"] == "Partner API Connector SDK" and e4["release_tier"] == "commercial_saas"
    assert e4["slsa_level"] == 2 and e4["sbom_cyclonedx_spdx_archived"] == 0
    assert e4["days_since_ssdf_attestation"] == 410 and e4["ci_secrets_sast_blocking"] == 0
    assert e4["score"] == 55
    assert _codes(d, "SSDF-04") == {
        "ssdf_sbom_missing_from_archive": "high",
        "ssdf_attestation_overdue_365d": "high",
        "ssdf_ci_secrets_sast_not_blocking": "medium",
    }

    for code, days in (("SSDF-05", 45), ("SSDF-06", 60)):
        assert m[code]["score"] == 100 and m[code]["findings"] == []
        assert m[code]["days_since_ssdf_attestation"] == days and m[code]["slsa_level"] == 3
    assert m["SSDF-05"]["pipeline_name"] == "Federal Agency Core Portal" and m["SSDF-05"]["release_tier"] == "federal_omb_m2218"
    assert m["SSDF-06"]["pipeline_name"] == "Defense Mission Container Registry" and m["SSDF-06"]["release_tier"] == "defense_mission"

    assert s["open_sca_pipelines_count"] == 2 and s["total_open_crit_high_sca_cves"] == 5
    assert s["signing_gap_count"] == 2
    assert s["slsa_below_l2_count"] == 3
    assert s["sbom_gap_count"] == 2
    assert s["deps_pin_gap_count"] == 2
    assert s["attestation_overdue_count"] == 2
    assert s["ci_gate_gap_count"] == 2
    assert s["avg_ssdf_score"] == round((0 + 20 + 70 + 55 + 100 + 100) / 6, 1)


def test_filters(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    td.cleanup()
    client = TestClient(fastapi_app)

    def codes(**params):
        return sorted(x["pipeline_code"] for x in _get(client, **params)["pipelines"])

    assert codes(release_tier="internal_platform") == ["SSDF-01"]
    assert codes(release_tier="embedded_firmware") == ["SSDF-02"]
    assert codes(release_tier="commercial_saas") == ["SSDF-03", "SSDF-04"]
    assert codes(release_tier="federal_omb_m2218") == ["SSDF-05"]
    assert codes(release_tier="defense-mission") == ["SSDF-06"]
    assert codes(release_tier="lunar") == SEED_CODES
    assert codes(status="fail") == ["SSDF-01", "SSDF-02", "SSDF-04"]
    assert codes(status="warn") == ["SSDF-03"]
    assert codes(status="pass") == ["SSDF-05", "SSDF-06"]
    assert codes(sbom_cyclonedx_spdx_archived="false") == ["SSDF-01", "SSDF-04"]
    assert codes(sbom_cyclonedx_spdx_archived="true") == ["SSDF-02", "SSDF-03", "SSDF-05", "SSDF-06"]
    assert codes(artifact_signing_enforced="false") == ["SSDF-01", "SSDF-02"]
    assert codes(artifact_signing_enforced="true") == ["SSDF-03", "SSDF-04", "SSDF-05", "SSDF-06"]
    assert codes(has_open_sca_cves="true") == ["SSDF-01", "SSDF-02"]
    assert codes(has_open_sca_cves="false") == ["SSDF-03", "SSDF-04", "SSDF-05", "SSDF-06"]
    assert codes(q="firmware") == ["SSDF-02"]
    assert codes(q="FEDERAL") == ["SSDF-05"]
    assert codes(q="partner integrations sdk release owner") == ["SSDF-04"]
    assert codes(q="ssdf-0") == SEED_CODES
    d = _get(client, status="fail", has_open_sca_cves="true")
    assert d["filters"]["status"] == "fail" and d["filters"]["has_open_sca_cves"] is True
    assert d["summary"]["total_pipelines"] == 2


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    td.cleanup()
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "attachment" in r.headers.get("content-disposition", "")
    body = r.text
    assert body.startswith("# Software Supply-Chain SBOM, SLSA v1.0 Provenance, Dependency-Pinning & OMB M-22-18 / NIST SP 800-218 SSDF Release-Pipeline Audit")
    for code in SEED_CODES:
        assert "| " + code + " |" in body
    assert "ssdf_open_crit_high_sca_cves" in body
    assert "ssdf_artifact_signing_disabled" in body
    assert "ssdf_slsa_level_0_no_provenance" in body
    assert "Release pipelines audited: 6 (pass 2, warn 1, fail 3)" in body
    for cid in CROSSWALK:
        assert "- " + cid in body
    r = TestClient(fastapi_app).get(URL, params={"format": "markdown", "status": "pass"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert "| SSDF-05 |" in body and "| SSDF-06 |" in body
    for code in ("SSDF-01", "SSDF-02", "SSDF-03", "SSDF-04"):
        assert "| " + code + " |" not in body
    assert "Release pipelines audited: 2 (pass 2, warn 0, fail 0)" in body
    assert "No findings." in body


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def test_scoring_rules_and_boundaries(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _pipeline(c, "R-CVE", open_crit_high_sca_cves=2)
        _pipeline(c, "R-SIGN", artifact_signing_enforced=0)
        _pipeline(c, "R-SLSA0", slsa_level=0)
        _pipeline(c, "R-SLSA1", slsa_level=1)
        _pipeline(c, "R-SLSA2", slsa_level=2)
        _pipeline(c, "R-SBOM", sbom_cyclonedx_spdx_archived=0)
        _pipeline(c, "R-PIN", deps_hash_pinned=0)
        _pipeline(c, "R-ATT365", ssdf_attestation_date=_ago(365))
        _pipeline(c, "R-ATT366", ssdf_attestation_date=_ago(366))
        _pipeline(c, "R-ATT-MISS", ssdf_attestation_date=None)
        _pipeline(c, "R-ATT-BAD", ssdf_attestation_date="not-a-date")
        _pipeline(c, "R-CI", ci_secrets_sast_blocking=0)
        _pipeline(c, "R-OK")
    d = _get(TestClient(fastapi_app))
    assert _one(d, "R-CVE")["score"] == 65 and _one(d, "R-CVE")["status"] == "fail"
    assert _codes(d, "R-CVE") == {"ssdf_open_crit_high_sca_cves": "critical"}
    assert _one(d, "R-SIGN")["score"] == 70 and _one(d, "R-SIGN")["status"] == "fail"
    assert _codes(d, "R-SIGN") == {"ssdf_artifact_signing_disabled": "critical"}
    assert _one(d, "R-SLSA0")["score"] == 75 and _one(d, "R-SLSA0")["status"] == "fail"
    assert _codes(d, "R-SLSA0") == {"ssdf_slsa_level_0_no_provenance": "critical"}
    assert _one(d, "R-SLSA1")["score"] == 85 and _one(d, "R-SLSA1")["status"] == "warn"
    assert _codes(d, "R-SLSA1") == {"ssdf_slsa_below_level_2": "high"}
    assert _one(d, "R-SLSA2")["score"] == 100 and _one(d, "R-SLSA2")["status"] == "pass"
    assert _one(d, "R-SBOM")["score"] == 80 and _one(d, "R-SBOM")["status"] == "warn"
    assert _codes(d, "R-SBOM") == {"ssdf_sbom_missing_from_archive": "high"}
    assert _one(d, "R-PIN")["score"] == 85 and _one(d, "R-PIN")["status"] == "warn"
    assert _codes(d, "R-PIN") == {"ssdf_deps_not_hash_pinned": "high"}
    assert _one(d, "R-ATT365")["score"] == 100 and _one(d, "R-ATT365")["status"] == "pass"
    assert _one(d, "R-ATT365")["days_since_ssdf_attestation"] == 365
    assert _one(d, "R-ATT366")["score"] == 85 and _one(d, "R-ATT366")["status"] == "warn"
    assert _codes(d, "R-ATT366") == {"ssdf_attestation_overdue_365d": "high"}
    assert _one(d, "R-ATT-MISS")["days_since_ssdf_attestation"] is None
    assert _codes(d, "R-ATT-MISS") == {"ssdf_attestation_overdue_365d": "high"}
    assert "attestation date missing" in _one(d, "R-ATT-MISS")["findings"][0]["detail"]
    assert _codes(d, "R-ATT-BAD") == {"ssdf_attestation_overdue_365d": "high"}
    assert _one(d, "R-CI")["score"] == 90 and _one(d, "R-CI")["status"] == "warn"
    assert _codes(d, "R-CI") == {"ssdf_ci_secrets_sast_not_blocking": "medium"}
    assert _one(d, "R-OK")["score"] == 100 and _one(d, "R-OK")["status"] == "pass" and _one(d, "R-OK")["findings"] == []


def test_score_floor_and_warn_band_below_threshold(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _pipeline(c, "F-ALL", open_crit_high_sca_cves=3, artifact_signing_enforced=0, slsa_level=0,
                  sbom_cyclonedx_spdx_archived=0, deps_hash_pinned=0, ssdf_attestation_date=None,
                  ci_secrets_sast_blocking=0)
        _pipeline(c, "F-BAND", sbom_cyclonedx_spdx_archived=0, deps_hash_pinned=0, ci_secrets_sast_blocking=0)
        _pipeline(c, "W-BAND", sbom_cyclonedx_spdx_archived=0, deps_hash_pinned=0)
    d = _get(TestClient(fastapi_app))
    x = _one(d, "F-ALL")
    assert x["score"] == 0 and x["status"] == "fail"
    assert x["critical_findings"] == 3 and x["high_findings"] == 3 and x["medium_findings"] == 1
    # -20 -15 -10 = 55, no critical finding, still fail because score < 60
    y = _one(d, "F-BAND")
    assert y["score"] == 55 and y["critical_findings"] == 0 and y["status"] == "fail"
    # -20 -15 = 65, warn
    z = _one(d, "W-BAND")
    assert z["score"] == 65 and z["status"] == "warn"


def test_crosswalk_ids_and_registered_in_apispec_and_sources_scrubbed(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["crosswalk_ids"] == CROSSWALK
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1690_ssdf_slsa_sbom_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines()
                         if "contracts/ssdf-slsa-sbom-provenance-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1690_ssdf_slsa_sbom_provenance_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "ssdf-slsa-sbom-provenance-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "ssdf-slsa-sbom-provenance-audit" in (ROOT / "docs/api/README.md").read_text()
