"""Tests for 180-Pillar Enterprise Server Posture Milestone (Pillars 176-180)."""
from fastapi.testclient import TestClient


def _boot(tmp_path, monkeypatch):
    monkeypatch.setenv("ITOPS_DB", str(tmp_path / "itops.db"))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    monkeypatch.setenv("ITOPS_P4", "1")
    import app.main as main_mod
    from app import db
    db.DB = str(tmp_path / "itops.db")
    db.init()
    from app import p4 as _p4
    for m in _p4.mods():
        if hasattr(m, "init"):
            m.init()
    from app.p4 import records, repcatalog, rfpshred, grc
    return main_mod, db, (records, repcatalog, rfpshred, grc)


def test_180p_milestone_auditors_and_rollup(tmp_path, monkeypatch):
    main_mod, db, (records, repcatalog, rfpshred, grc) = _boot(tmp_path, monkeypatch)

    db.ex("INSERT INTO changes(id,title,risk,status,backout) VALUES(1,'Core Router Upgrade','Critical','Closed','')")
    db.ex("INSERT INTO change_notes(id,change_id,ts,author,note) VALUES(1,1,'2026-12-25','','Applied patch')")

    db.ex("INSERT INTO alerts(id,ts,kind,severity,message,delivered) VALUES(1,'2026-12-25','disk','critical','Disk 99%','')")
    db.ex("INSERT INTO report_favorites(username,org_id,report_key,created) VALUES('svc-ops',0,'exec_summary','2026-12-25')")

    db.ex("INSERT INTO bd_documents(id,org_id,opp_id,filename,sha256) VALUES(1,1,1,'RFP-001.pdf','')")
    db.ex("INSERT INTO bd_reviews(id,org_id,opp_id,color,status,signed_by) VALUES(1,1,1,'Red','Completed','')")
    db.ex("INSERT INTO bd_review_comments(id,org_id,review_id,severity,comment,disposition) VALUES(1,1,1,'Major','Missing pricing narrative','Open')")
    db.ex("INSERT INTO bd_submission(opp_id,org_id,receipt_ref,receipt_sha256) VALUES(1,1,'','')")

    db.ex("INSERT INTO subnets(id,site,vlan_id,cidr,gateway) VALUES(1,'HQ',10,'','')")
    db.ex("INSERT INTO ip_addrs(id,subnet_id,ip,hostname,asset_id,status) VALUES(1,1,'192.0.2.50','',NULL,'Allocated')")
    db.ex("INSERT INTO switch_ports(id,asset_id,ifname,status,vlan,description) VALUES(1,1,'Gi1/0/1','up',1,'')")

    db.ex("INSERT INTO entitlements(id,vendor_id,serial,level,expires) VALUES(1,1,'SN-0001','24x7','2020-01-01')")
    db.ex("INSERT INTO circuits(id,carrier,circuit_id,bandwidth,a_site,z_site) VALUES(1,'CarrierA','CKT-1','','','')")
    db.ex("INSERT INTO vendor_cases(id,vendor_id,case_no,status) VALUES(1,1,'','Open')")
    db.ex("INSERT INTO ansible_jobs(id,playbook,status) VALUES(1,'harden.yml','Failed')")

    r176 = records.audit_change_record_journal()
    r177 = repcatalog.audit_report_catalog_governance()
    r178 = rfpshred.audit_rfp_shred_review_custody()
    r179 = grc.audit_ipam_switchport_hygiene()
    r180 = grc.audit_circuit_entitlement_vendor_case()

    assert r176["finding_count"] >= 3 and r176["score"] < 100
    assert r177["finding_count"] >= 2 and r177["score"] < 100
    assert r178["finding_count"] >= 4 and r178["score"] < 100
    assert r179["finding_count"] >= 4 and r179["score"] < 100
    assert r180["finding_count"] >= 4 and r180["score"] < 100

    rollup = grc.audit_enterprise_server_posture()
    assert len(rollup["pillars"]) == 180
    keys = {p["key"] for p in rollup["pillars"]}
    for k in (
        "change_record_journal",
        "report_catalog_governance",
        "rfp_shred_review_custody",
        "ipam_switchport_hygiene",
        "circuit_entitlement_vendor_case",
    ):
        assert k in keys

    assert "Change Record Journal" in records._render_change_record_journal_md(r176)
    assert "Report Catalog Governance" in repcatalog._render_report_catalog_governance_md(r177)
    assert "RFP Shred" in rfpshred._render_rfp_shred_review_custody_md(r178)
    assert "IPAM Subnet Allocation" in grc._render_ipam_switchport_hygiene_md(r179)
    assert "Telecom Circuit" in grc._render_circuit_entitlement_vendor_case_md(r180)

    client = TestClient(main_mod.app)
    for path in (
        "/api/v1/compliance/change-record-journal-audit",
        "/api/v1/compliance/report-catalog-governance-audit",
        "/api/v1/compliance/rfp-shred-review-custody-audit",
        "/api/v1/compliance/ipam-switchport-hygiene-audit",
        "/api/v1/compliance/circuit-entitlement-vendor-case-audit",
    ):
        resp = client.get(path)
        assert resp.status_code in (401, 403), f"{path} returned {resp.status_code}"
