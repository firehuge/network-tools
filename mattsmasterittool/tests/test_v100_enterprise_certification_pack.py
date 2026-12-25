"""Tests for the 1.0.0-beta.1 Unified Enterprise & GovCon Go-Live Certification Pack."""
import datetime as dt
import os
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v100_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec

URL = "/api/v1/exec/enterprise-certification-pack"
PILLAR_IDS = [
    "govcon_financial_dcaa", "dcma_business_systems_property", "sba_small_business", "capture_proposal_protest",
    "cyber_cmmc_nist", "network_zero_trust_edge", "resilience_dr_incident_sla", "enterprise_tco_board_governance",
]
STATUSES = {"certified_ready", "remediation_required", "critical_blocker"}


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _day(delta):
    return (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=delta)).isoformat()


def _check_shape(d):
    assert d["release_milestone"] == "1.0.0-beta.1"
    assert [p["id"] for p in d["pillars"]] == PILLAR_IDS
    for p in d["pillars"]:
        assert 0 <= p["score"] <= 100
        assert p["status"] in STATUSES
        assert isinstance(p["evidence_count"], int) and p["evidence_count"] >= 0
        assert p["key_metric"]
    assert 0 <= d["certification_score"] <= 100
    assert d["grade"] in {"A", "B", "C", "D", "F"}
    assert d["certification_tier"] in {"Audit-Ready Enterprise", "Conditional Go-Live", "Remediation Required"}
    score = d["certification_score"]
    expected = "Audit-Ready Enterprise" if score >= 85 else ("Conditional Go-Live" if score >= 70 else "Remediation Required")
    assert d["certification_tier"] == expected
    assert d["summary"]["pillars_total"] == 8
    assert isinstance(d["attestation_manifest"], list) and d["attestation_manifest"]
    assert isinstance(d["blockers"], list)
    assert isinstance(d["executive_next_actions"], list) and d["executive_next_actions"]
    for fw in ("FAR Part 15", "FAR Part 19", "FAR Part 45", "DFARS 252.242-7005", "DFARS 252.245-7003", "DCAA", "EIA-748",
               "NIST SP 800-53", "NIST SP 800-161", "NIST SP 800-171", "NIST SP 800-190", "NIST SP 800-207", "CMMC 2.0",
               "CIS v8", "PCI-DSS 4.0", "SOC 2", "ISO 27001", "ISO 22301"):
        assert fw in d["frameworks"]


def test_fresh_db_graceful(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        r = cl.get(URL)
        assert r.status_code == 200, r.text
        assert r.headers["content-type"].startswith("application/json")
        d = r.json()
        _check_shape(d)
        assert d["org_label"] == "MMIT Enterprise"
        # Missing evidence is remediation, never a crash; pillars without records are not certified.
        for p in d["pillars"]:
            assert p["status"] != "certified_ready" or p["evidence_count"] > 0


def _pillar(d, pid):
    return next(p for p in d["pillars"] if p["id"] == pid)


def test_populated_db_reflects_live_counts(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        before = cl.get(URL).json()
        with conn() as c:
            kid = c.execute(
                "INSERT INTO fin_customer_contracts(org_id, name, kind, value, status) VALUES(1, 'Cert Pack Contract', 'CPFF', 2000000, 'Active')"
            ).lastrowid
            clid = c.execute(
                "INSERT INTO k_clins(contract_id, clin, description, ceiling, funded) VALUES(?, '0001', 'Ops', 2000000, 0)", (kid,)
            ).lastrowid
            c.execute("INSERT INTO k_mods(contract_id, mod_no, kind, funding_delta) VALUES(?, 'P00001', 'Funding', '{\"0001\": 1000000}')", (kid,))
            c.execute("UPDATE k_clins SET funded=1000000 WHERE id=?", (clid,))
            c.execute("INSERT INTO k_burn(contract_id, clin_id, month, source, amount) VALUES(?, ?, '2026-11', 'Labor', 1100000)", (kid, clid))
            c.execute("INSERT INTO k_evm(contract_id, period, bac, pv, ev, ac) VALUES(?, '2026-11', 2000000, 500000, 400000, 520000)", (kid,))
            c.execute(
                "INSERT INTO k_gfp_property(org_id, contract_id, property_tag, iuid, property_type, description, unit_value, custodian, "
                "last_inventory_ts, ltdd_status, disposition_status) VALUES(1, ?, 'GFP-100', '', 'GFP', 'Server rack', 25000, '', ?, 'open', 'active')",
                (kid, _day(-500)),
            )
            c.execute(
                "INSERT INTO k_gfp_property(org_id, contract_id, property_tag, iuid, property_type, description, unit_value, custodian, "
                "last_inventory_ts, ltdd_status, disposition_status) VALUES(1, ?, 'GFP-101', 'D0TESTGFP101', 'CAP', 'Laptop', 2000, 'Custodian B', ?, '', 'active')",
                (kid, _day(-10)),
            )
            c.execute(
                "INSERT INTO k_sb_subcontracting_plans(org_id, contract_id, plan_type, reporting_period, total_subcontract_dollars, sb_goal_pct, "
                "sb_actual_dollars, esrs_isr_status, esrs_ssr_status, good_faith_effort_documented) "
                "VALUES(1, ?, 'Individual', 'FY2026 H1', 1000000, 30, 100000, 'Overdue', 'Submitted', 0)",
                (kid,),
            )
            oid = c.execute("INSERT INTO bd_opps(org_id, name, stage) VALUES(1, 'Cert Pack Opportunity', 'Proposal')").lastrowid
            c.execute("INSERT INTO bd_requirements(opp_id, ref, text, req_type, response_status, owner) VALUES(?, 'L.1', 'Shall comply', 'mandatory', 'open', '')", (oid,))
            c.execute("INSERT INTO bd_requirements(opp_id, ref, text, req_type, response_status, owner) VALUES(?, 'L.2', 'Shall price', 'mandatory', 'open', '')", (oid,))
            aid = c.execute("INSERT INTO assets(name, type, status) VALUES('cert-pack-fw', 'firewall', 'up')").lastrowid
            c.execute("INSERT INTO findings(asset_id, source, title, severity, status) VALUES(?, 'scan', 'Critical exposure', 'critical', 'open')", (aid,))
        after = cl.get(URL).json()
        _check_shape(after)

        fin_b, fin_a = _pillar(before, "govcon_financial_dcaa"), _pillar(after, "govcon_financial_dcaa")
        assert fin_a["evidence_count"] >= fin_b["evidence_count"] + 4
        assert "1 contracts" in fin_a["key_metric"] or "contracts" in fin_a["key_metric"]
        assert fin_a["status"] == "critical_blocker"
        assert any("100%" in b for b in fin_a["blockers"])

        prop = _pillar(after, "dcma_business_systems_property")
        assert prop["evidence_count"] >= _pillar(before, "dcma_business_systems_property")["evidence_count"] + 2
        assert "2 active GFP/CAP items" in prop["key_metric"]
        assert prop["status"] == "critical_blocker"
        assert any("IUID" in i for i in prop["issues"])

        sb = _pillar(after, "sba_small_business")
        assert sb["evidence_count"] >= 1
        assert sb["status"] == "critical_blocker"
        assert any("52.219-16" in b for b in sb["blockers"])

        cap = _pillar(after, "capture_proposal_protest")
        assert "2/2 mandatory requirements open" in cap["key_metric"]
        assert cap["status"] == "critical_blocker"

        cy = _pillar(after, "cyber_cmmc_nist")
        assert "1 critical" in cy["key_metric"]
        assert cy["status"] == "critical_blocker"

        assert after["summary"]["evidence_total"] > before["summary"]["evidence_total"]
        assert after["certification_score"] < before["certification_score"]
        assert after["blockers"]
        assert any(a["priority"] == "P1" for a in after["executive_next_actions"])


def test_markdown_exports(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        for fmt in ("md", "markdown"):
            r = cl.get(URL, params={"format": fmt})
            assert r.status_code == 200
            assert r.headers["content-type"].startswith("text/markdown")
            text = r.text
            assert "# MMIT 1.0.0-beta.1 Enterprise & GovCon Certification Pack" in text
            assert "## Readiness Pillar Scorecard" in text
            assert "## Attestation Manifest" in text
            assert "## Blockers" in text
            assert "## Executive Next Actions" in text
            assert "## Executive Sign-Off" in text
            assert "GET /api/v1/contracts/gfp-property-audit" in text
            assert "DFARS 252.245-7003" in text
            for name in ("GovCon Financial & DCAA Controls", "SBA Small Business & Socioeconomic Compliance",
                         "Enterprise TCO Consolidation & Board Governance"):
                assert name in text


def test_org_label_override(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        d = cl.get(URL, params={"org_label": "Example Federal Programs"}).json()
        assert d["org_label"] == "Example Federal Programs"
        m = cl.get(URL, params={"format": "markdown", "org_label": "Example Federal Programs"})
        assert "**Organization:** Example Federal Programs" in m.text
        blank = cl.get(URL, params={"org_label": "   "}).json()
        assert blank["org_label"] == "MMIT Enterprise"


def test_scope_is_compliance_read(monkeypatch):
    seen = _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        assert cl.get(URL).status_code == 200
    assert seen and all(s == "compliance:read" for s in seen)
    assert apispec.PUBLIC[("GET", URL)]["scope"] == "compliance:read"
    assert ("GET", URL) in apispec.SINGLE_OBJECTS


def test_requires_auth():
    with TestClient(fastapi_app) as cl:
        assert cl.get(URL).status_code in (401, 403)
