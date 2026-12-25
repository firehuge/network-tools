"""Tests for v6.10 Enterprise & GovCon Supply-Chain SBOM, EO 14028 / OMB M-22-18 / M-23-16 Self-Attestation & NIST SSDF Software Assurance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v610_sbom_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

URL = "/api/v1/contracts/sbom-eo14028-assurance-audit"
ROOT = Path(__file__).resolve().parent.parent
BANNED = "c" + "ov"
ALL_CODES = {
    "kev_vulnerability_present", "missing_machine_readable_sbom", "eo14028_attestation_missing_or_expired",
    "artifact_signature_unverified", "unpatched_critical_cves", "stale_sbom", "slsa_provenance_below_level_2",
    "eo14028_attestation_expiring_within_45d", "missing_vex_statement", "elevated_high_cve_backlog", "open_ssdf_poam",
}
COLUMNS = (
    "id", "artifact_code", "product_name", "vendor_name", "release_version", "contract_id", "sbom_format",
    "sbom_generated_date", "component_count", "kev_vuln_count", "critical_cve_count", "high_cve_count",
    "vex_statement_present", "eo14028_attestation_signed", "eo14028_attestation_expiry", "slsa_provenance_level",
    "artifact_signature_verified", "ssdf_poam_open_count", "deployment_tier", "status", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_artifacts", "pass_count", "warn_count", "fail_count", "overall_grade", "average_score", "total_components",
    "total_kev_vulns", "total_critical_cves", "total_high_cves", "missing_sbom_count", "unattested_count",
    "unsigned_count", "stale_sbom_count", "open_ssdf_poam_total",
)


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
    kcontracts.ensure_sbom_software_attestation_table()
    c.execute("DELETE FROM k_sbom_software_attestations")


def _art(c, code, product="Generic Software Product", **kw):
    row = dict(
        artifact_code=code, product_name=product, vendor_name="Generic Software Vendor", release_version="1.0.0",
        contract_id=None, sbom_format="cyclonedx_1_5", sbom_generated_date=_shift(-10), component_count=100,
        kev_vuln_count=0, critical_cve_count=0, high_cve_count=0, vex_statement_present=1, eo14028_attestation_signed=1,
        eo14028_attestation_expiry=_shift(200), slsa_provenance_level=2, artifact_signature_verified=1,
        ssdf_poam_open_count=0, deployment_tier="production", status="active", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_sbom_software_attestations(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _art(c, "ART-01")
    _art(c, "ART-02", kev_vuln_count=1)
    _art(c, "ART-03", sbom_format="none")
    _art(c, "ART-04", sbom_generated_date=None)
    _art(c, "ART-05", sbom_generated_date="not-a-date")
    _art(c, "ART-06", eo14028_attestation_signed=0)
    _art(c, "ART-07", eo14028_attestation_expiry=_shift(-1))
    _art(c, "ART-08", artifact_signature_verified=0)
    _art(c, "ART-09", critical_cve_count=1)
    _art(c, "ART-10", sbom_generated_date=_shift(-91))
    _art(c, "ART-11", sbom_generated_date=_shift(-90))
    _art(c, "ART-12", slsa_provenance_level=1)
    _art(c, "ART-13", eo14028_attestation_expiry=_shift(45))
    _art(c, "ART-14", eo14028_attestation_expiry=_shift(0))
    _art(c, "ART-15", eo14028_attestation_expiry=_shift(46))
    _art(c, "ART-16", vex_statement_present=0)
    _art(c, "ART-17", high_cve_count=5)
    _art(c, "ART-18", high_cve_count=4)
    _art(c, "ART-19", ssdf_poam_open_count=3)
    _art(c, "ART-20", deployment_tier="staging", status="retired", sbom_format="spdx_2_3", contract_id=7171)
    _art(c, "ART-21", deployment_tier="internal", status="blocked", kev_vuln_count=3, sbom_format="none",
         eo14028_attestation_signed=0, artifact_signature_verified=0)
    _art(c, "ART-22", deployment_tier="mission_critical", status="remediation", vex_statement_present=0,
         high_cve_count=6, ssdf_poam_open_count=1)


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    return {f["code"]: f["severity"] for f in d["findings"] if f["artifact_code"] == code}


def test_empty_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_sbom_software_attestations")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    assert s["total_artifacts"] == 0
    assert s["average_score"] == 100.0
    assert s["overall_grade"] == "PASS"
    assert s["pass_count"] == s["warn_count"] == s["fail_count"] == 0
    assert d["artifacts"] == [] and d["findings"] == [] and d["prioritized_remediation"] == []
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_sbom_software_attestations)").fetchall()}
    assert cols == set(COLUMNS)


def test_json_structure_calculations_and_scoring(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    for k in ("generated_at", "as_of_date", "filters", "summary", "artifacts", "findings",
              "prioritized_remediation", "calculation_notes", "standards_references"):
        assert k in d, k
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert set(d["filters"]) == {"deployment_tier", "status", "sbom_format", "kev_only", "unattested_only", "contract_id"}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    m = {x["artifact_code"]: x for x in d["artifacts"]}
    assert s["total_artifacts"] == 22
    assert s["pass_count"] + s["warn_count"] + s["fail_count"] == 22
    assert s["average_score"] == round(sum(x["compliance_score"] for x in d["artifacts"]) / 22, 1)
    assert s["overall_grade"] == "FAIL"
    assert m["ART-01"]["sbom_age_days"] == 10
    assert m["ART-01"]["days_to_attestation_expiry"] == 200
    assert m["ART-04"]["sbom_age_days"] is None
    assert m["ART-05"]["sbom_age_days"] is None
    assert m["ART-10"]["sbom_age_days"] == 91
    assert m["ART-07"]["days_to_attestation_expiry"] == -1
    assert m["ART-13"]["days_to_attestation_expiry"] == 45
    assert s["total_components"] == sum(x["component_count"] for x in d["artifacts"])
    assert s["total_kev_vulns"] == 4
    assert s["total_critical_cves"] == 1
    assert s["total_high_cves"] == sum(x["high_cve_count"] for x in d["artifacts"])
    assert s["missing_sbom_count"] == 4
    assert s["unattested_count"] == 3
    assert s["unsigned_count"] == 2
    assert s["stale_sbom_count"] == 1
    assert s["open_ssdf_poam_total"] == 4
    assert {f["code"] for f in d["findings"]} <= ALL_CODES
    assert d["prioritized_remediation"] and d["prioritized_remediation"][0]["severity"] == "CRITICAL"
    assert [x["priority"] for x in d["prioritized_remediation"]] == list(range(1, len(d["prioritized_remediation"]) + 1))
    assert [x["citation"] for x in d["standards_references"]] == [
        "EO 14028 Section 4 Enhancing Software Supply Chain Security",
        "OMB M-22-18 & M-23-16 Software Self-Attestation",
        "NIST SP 800-218 Secure Software Development Framework (SSDF)",
        "NTIA / CISA Minimum Elements for an SBOM (CycloneDX / SPDX)",
    ]


def test_finding_severities_and_grades(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    m = {x["artifact_code"]: x for x in d["artifacts"]}
    assert _codes(d, "ART-01") == {}
    assert _codes(d, "ART-02") == {"kev_vulnerability_present": "CRITICAL"}
    assert _codes(d, "ART-03") == {"missing_machine_readable_sbom": "CRITICAL"}
    assert _codes(d, "ART-04") == {"missing_machine_readable_sbom": "CRITICAL"}
    assert _codes(d, "ART-05") == {"missing_machine_readable_sbom": "CRITICAL"}
    assert _codes(d, "ART-06") == {"eo14028_attestation_missing_or_expired": "CRITICAL"}
    assert _codes(d, "ART-07") == {"eo14028_attestation_missing_or_expired": "CRITICAL"}
    assert _codes(d, "ART-08") == {"artifact_signature_unverified": "CRITICAL"}
    assert _codes(d, "ART-09") == {"unpatched_critical_cves": "HIGH"}
    assert _codes(d, "ART-10") == {"stale_sbom": "HIGH"}
    assert _codes(d, "ART-11") == {}
    assert _codes(d, "ART-12") == {"slsa_provenance_below_level_2": "HIGH"}
    assert _codes(d, "ART-13") == {"eo14028_attestation_expiring_within_45d": "HIGH"}
    assert _codes(d, "ART-14") == {"eo14028_attestation_expiring_within_45d": "HIGH"}
    assert _codes(d, "ART-15") == {}
    assert _codes(d, "ART-16") == {"missing_vex_statement": "MEDIUM"}
    assert _codes(d, "ART-17") == {"elevated_high_cve_backlog": "MEDIUM"}
    assert _codes(d, "ART-18") == {}
    assert _codes(d, "ART-19") == {"open_ssdf_poam": "MEDIUM"}
    assert _codes(d, "ART-21") == {
        "kev_vulnerability_present": "CRITICAL", "missing_machine_readable_sbom": "CRITICAL",
        "eo14028_attestation_missing_or_expired": "CRITICAL", "artifact_signature_unverified": "CRITICAL",
    }
    assert _codes(d, "ART-22") == {
        "missing_vex_statement": "MEDIUM", "elevated_high_cve_backlog": "MEDIUM", "open_ssdf_poam": "MEDIUM",
    }
    for code in ("ART-02", "ART-03", "ART-04", "ART-05", "ART-06", "ART-07", "ART-08", "ART-21"):
        assert m[code]["risk_grade"] == "FAIL", code
    for code in ("ART-09", "ART-10", "ART-12", "ART-13", "ART-14"):
        assert m[code]["risk_grade"] == "WARN", code
    # Three medium findings score 85 with no high finding, so the grade stays PASS per the scoring rule (WARN only if score < 85 or any high).
    for code in ("ART-01", "ART-11", "ART-15", "ART-16", "ART-17", "ART-18", "ART-19", "ART-20", "ART-22"):
        assert m[code]["risk_grade"] == "PASS", code
    assert m["ART-02"]["compliance_score"] == 75.0
    assert m["ART-09"]["compliance_score"] == 88.0
    assert m["ART-16"]["compliance_score"] == 95.0
    assert m["ART-21"]["compliance_score"] == 0.0
    assert m["ART-22"]["compliance_score"] == 85.0
    sev = [f["severity"] for f in d["findings"]]
    assert sev == sorted(sev, key={"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}.get)


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, deployment_tier="Mission-Critical")
    assert d["filters"]["deployment_tier"] == "mission_critical"
    assert [x["artifact_code"] for x in d["artifacts"]] == ["ART-22"]
    d = _get(client, status="retired")
    assert d["filters"]["status"] == "retired" and [x["artifact_code"] for x in d["artifacts"]] == ["ART-20"]
    d = _get(client, status="BLOCKED")
    assert [x["artifact_code"] for x in d["artifacts"]] == ["ART-21"]
    d = _get(client, sbom_format="spdx_2_3")
    assert d["filters"]["sbom_format"] == "spdx_2_3" and [x["artifact_code"] for x in d["artifacts"]] == ["ART-20"]
    d = _get(client, sbom_format="none")
    assert sorted(x["artifact_code"] for x in d["artifacts"]) == ["ART-03", "ART-21"]
    d = _get(client, kev_only="1")
    assert d["filters"]["kev_only"] is True
    assert sorted(x["artifact_code"] for x in d["artifacts"]) == ["ART-02", "ART-21"]
    assert {f["artifact_code"] for f in d["findings"]} <= {"ART-02", "ART-21"}
    d = _get(client, kev_only="true")
    assert len(d["artifacts"]) == 2
    d = _get(client, kev_only="0")
    assert d["summary"]["total_artifacts"] == 22
    d = _get(client, unattested_only="true")
    assert d["filters"]["unattested_only"] is True
    assert sorted(x["artifact_code"] for x in d["artifacts"]) == ["ART-06", "ART-07", "ART-21"]
    d = _get(client, contract_id=7171)
    assert d["filters"]["contract_id"] == 7171
    assert [x["artifact_code"] for x in d["artifacts"]] == ["ART-20"]
    d = _get(client, deployment_tier="bogus", status="bogus", sbom_format="bogus", contract_id="abc")
    assert d["summary"]["total_artifacts"] == 22


def test_markdown_output(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    for fmt in ("md", "markdown"):
        r = client.get(URL, params={"format": fmt})
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/markdown")
        body = r.text
        assert body.startswith("# Executive SBOM")
        for h in ("## Summary", "## Artifacts", "## Findings", "## Prioritized Remediation", "## Standards References"):
            assert h in body
        assert "ART-02" in body and "kev_vulnerability_present" in body
        assert "EO 14028 Section 4" in body and "NIST SP 800-218" in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "retired"})
    assert "kev_vulnerability_present" not in r.text and "ART-20" in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v610", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_db(mod, runs=1):
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE fin_customer_contracts (id INTEGER PRIMARY KEY, name TEXT)")
    c.executemany("INSERT INTO fin_customer_contracts(id, name) VALUES(?, ?)", [(1, "Demo A"), (2, "Demo B")])
    c.commit()
    c.close()
    s = mod.Seeder(db)
    for _ in range(runs):
        mod.seed_610_sbom_eo14028_assurance_demo(s, 1, {})
    s.db.commit()
    s.db.row_factory = sqlite3.Row
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_sbom_software_attestations ORDER BY artifact_code").fetchall()]
    s.db.close()
    return td, rows


def test_demo_seed_six_artifacts_grades_and_idempotent(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    main_src = inspect.getsource(mod.main)
    assert "seed_610_sbom_eo14028_assurance_demo(s, org, A)" in main_src
    assert main_src.index("seed_590_sam_license_trueup_demo(s, org, A)") < main_src.index("seed_610_sbom_eo14028_assurance_demo(s, org, A)")
    assert BANNED not in inspect.getsource(mod.seed_610_sbom_eo14028_assurance_demo).lower()
    td, rows = _seed_demo_db(mod, runs=2)
    with td:
        assert len(rows) == 6
        for r in rows:
            assert BANNED not in " ".join(str(x) for x in r.values()).lower()

    with conn() as c:
        _reset(c)
        for row in rows:
            cols = [k for k in row if k != "id"]
            c.execute("INSERT INTO k_sbom_software_attestations(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(row[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    m = {x["product_name"]: x for x in d["artifacts"]}
    assert d["summary"]["total_artifacts"] == 6
    assert m["Legacy Billing Portal"]["risk_grade"] == "FAIL"
    assert {"kev_vulnerability_present", "missing_machine_readable_sbom"} <= set(m["Legacy Billing Portal"]["finding_codes"])
    assert m["Cloud Identity Broker"]["risk_grade"] == "FAIL"
    assert m["Cloud Identity Broker"]["days_to_attestation_expiry"] == -15
    assert {"eo14028_attestation_missing_or_expired", "artifact_signature_unverified"} <= set(m["Cloud Identity Broker"]["finding_codes"])
    assert m["Edge Telemetry Agent"]["risk_grade"] == "WARN"
    assert m["Edge Telemetry Agent"]["sbom_age_days"] == 120
    assert {"stale_sbom", "slsa_provenance_below_level_2"} <= set(m["Edge Telemetry Agent"]["finding_codes"])
    assert m["Internal DevOps Runner"]["risk_grade"] == "WARN"
    assert m["Internal DevOps Runner"]["critical_cve_count"] == 2
    assert {"unpatched_critical_cves", "missing_vex_statement"} <= set(m["Internal DevOps Runner"]["finding_codes"])
    assert m["Core Mission Platform"]["risk_grade"] == "PASS"
    assert m["Defense Analytics Engine"]["risk_grade"] == "PASS"
    s = d["summary"]
    assert (s["pass_count"], s["warn_count"], s["fail_count"]) == (2, 2, 2)
    assert s["overall_grade"] == "FAIL"


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("SBOM_ATTESTATION_SCHEMA = "):]
    assert BANNED not in txt.lower()
    assert BANNED not in (ROOT / "tests/test_v610_sbom_eo14028_assurance_audit.py").read_text().lower()
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_610_sbom_eo14028_assurance_demo"):seed_src.index("def main(argv=None):")]
    assert BANNED not in seed_src.lower()
    assert "sbom-eo14028-assurance-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
