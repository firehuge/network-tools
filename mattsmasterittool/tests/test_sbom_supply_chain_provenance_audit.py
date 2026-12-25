import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

os.environ.setdefault("ITOPS_POLLER", "0")
os.environ.setdefault("ITOPS_SCANNER", "0")
os.environ.setdefault("ITOPS_RUNNER", "0")
os.environ.setdefault("ITOPS_P4", "0")

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import app.db as adb
from app.main import app as fastapi_app
from app.p4 import sbom as p4_sbom


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_sbom_supply_chain.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        with adb.conn() as c:
            c.executescript(p4_sbom.SCHEMA)
            c.executescript(p4_sbom._OPENSSF_SCHEMA)
        yield db_path


def test_clean_empty_sbom_scores_100(isolated_db):
    res = p4_sbom.audit_sbom_supply_chain_provenance()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_stale_sbom_missing_purl_copyleft_openssf_and_osv(isolated_db):
    old_ts = (datetime.now(timezone.utc) - timedelta(days=150)).strftime("%Y-%m-%dT%H:%M:%SZ")
    now_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    doc_id = adb.ex(
        "INSERT INTO sbom_docs(product, version, fmt, uploaded, who) VALUES('core-api', '2.1.0', 'cyclonedx', ?, 'svc-ops')",
        (old_ts,),
    )
    adb.ex(
        "INSERT INTO sbom_comps(doc_id, name, version, purl, ecosystem, license) VALUES(?, 'mystery-lib', '', '', 'pypi', '')",
        (doc_id,),
    )
    adb.ex(
        "INSERT INTO sbom_comps(doc_id, name, version, purl, ecosystem, license) VALUES(?, 'copyleft-pkg', '1.0.0', 'pkg:pypi/copyleft-pkg@1.0.0', 'pypi', 'AGPL-3.0-only')",
        (doc_id,),
    )
    adb.ex(
        "INSERT INTO sbom_openssf_scores(repo, score, grade, scorecard_date, audited_at) VALUES('github.com/example/unmaintained', 2.4, 'F', ?, ?)",
        (now_ts, now_ts),
    )
    adb.ex(
        "INSERT INTO sbom_osv_findings(asset_id, pkg_manager, ecosystem, pkg_name, pkg_version, vuln_count, scanned_at) "
        "VALUES(1, 'pip', 'PyPI', 'old-crypto', '0.9.1', 6, ?)",
        (now_ts,),
    )

    res = p4_sbom.audit_sbom_supply_chain_provenance()
    codes = {f["code"] for f in res["findings"]}
    assert "SBOM_DOC_STALE" in codes
    assert "SBOM_COMP_MISSING_PURL" in codes
    assert "SBOM_COMP_UNKNOWN_LICENSE" in codes
    assert "SBOM_COMP_COPYLEFT_LICENSE" in codes
    assert "SBOM_OPENSSF_LOW_SCORE" in codes
    assert "SBOM_OSV_VULNERABLE_PACKAGE" in codes
    assert res["summary"]["score"] <= 55


def test_healthy_sbom_supply_chain_passes_cleanly(isolated_db):
    now_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc_id = adb.ex(
        "INSERT INTO sbom_docs(product, version, fmt, uploaded, who) VALUES('edge-svc', '3.0.0', 'cyclonedx', ?, 'svc-ops')",
        (now_ts,),
    )
    adb.ex(
        "INSERT INTO sbom_comps(doc_id, name, version, purl, ecosystem, license) VALUES(?, 'httpx', '0.28.1', 'pkg:pypi/httpx@0.28.1', 'pypi', 'BSD-3-Clause')",
        (doc_id,),
    )
    adb.ex(
        "INSERT INTO sbom_openssf_scores(repo, score, grade, scorecard_date, audited_at) VALUES('github.com/encode/httpx', 8.2, 'A', ?, ?)",
        (now_ts, now_ts),
    )
    res = p4_sbom.audit_sbom_supply_chain_provenance()
    assert res["summary"]["score"] == 100
    assert res["summary"]["findings_total"] == 0


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_sbom, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch.object(p4_sbom, "require", return_value=None):
        r_json = client.get("/api/v1/sbom/supply-chain-provenance-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/sbom/supply-chain-provenance-audit?format=md")
        assert r_md.status_code == 200
        assert "Software Supply-Chain SBOM Provenance, License Risk & OpenSSF Audit" in r_md.text
