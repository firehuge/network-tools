"""Tests for 185-Pillar Enterprise Server Posture Milestone (Pillars 181-185)."""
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
    from app.p4 import grc
    return main_mod, db, grc


def test_185p_milestone_auditors_and_rollup(tmp_path, monkeypatch):
    main_mod, db, grc = _boot(tmp_path, monkeypatch)

    db.ex("INSERT INTO certs(id,name,host,key_type,key_size,sig_alg,not_after,auto_renew) VALUES(1,'expired-tls','192.0.2.10','RSA',1024,'sha1WithRSAEncryption','2020-01-01',0)")
    db.ex("INSERT INTO certs(id,name,host,key_type,key_size,sig_alg,not_after,auto_renew) VALUES(2,'expiring-soon','192.0.2.11','RSA',2048,'sha256WithRSAEncryption','2027-01-05',0)")

    db.ex("INSERT INTO cves(cve_id,cvss,severity,kev,kev_due) VALUES('CVE-2026-0001',9.8,'Critical',1,'2020-01-01')")
    db.ex("INSERT INTO cves(cve_id,cvss,severity,kev,kev_due) VALUES('CVE-2026-0002',7.5,'High',0,'')")
    db.ex("INSERT INTO asset_cves(asset_id,cve_id,status) VALUES(1,'CVE-2026-0001','Open')")
    db.ex("INSERT INTO asset_cves(asset_id,cve_id,status) VALUES(1,'CVE-2026-0002','Open')")

    db.ex("INSERT INTO assets(id,name,owner_group,eol_date,snmp_community,cpu,mem,disk) VALUES(1,'legacy-app-01','','2020-01-01','public',95.0,92.0,91.0)")

    db.ex("INSERT INTO cloud_accounts(id,provider,name,owner_group,status) VALUES(1,'aws','prod-acct','','error')")
    db.ex("INSERT INTO cloud_resources(id,account_id,rid,name,owner,project,attached,est_monthly) VALUES(1,1,'vol-001','orphan-vol','','',0,45.0)")

    db.ex("INSERT INTO users(id,username,pw_hash,source) VALUES(999,'svc-nopw','','local')")
    db.ex("INSERT INTO tickets(id,title,assignee,priority,status,due) VALUES(1,'Prod DB Outage','','Critical','Open','2020-01-01')")
    db.ex("INSERT INTO audit(id,ts,who,action) VALUES(999,'2026-12-25','','policy_update')")

    r181 = grc.audit_server_tls_cert_inventory()
    r182 = grc.audit_server_cve_kev_sla()
    r183 = grc.audit_cmdb_eol_resource_saturation()
    r184 = grc.audit_multicloud_account_finops()
    r185 = grc.audit_core_platform_auth_ticket()

    assert r181["finding_count"] >= 3 and r181["score"] < 100
    assert r182["finding_count"] >= 3 and r182["score"] < 100
    assert r183["finding_count"] >= 4 and r183["score"] < 100
    assert r184["finding_count"] >= 4 and r184["score"] < 100
    assert r185["finding_count"] >= 4 and r185["score"] < 100

    rollup = grc.audit_enterprise_server_posture()
    assert len(rollup["pillars"]) >= 185
    keys = {p["key"] for p in rollup["pillars"]}
    for k in (
        "server_tls_cert_inventory",
        "server_cve_kev_sla",
        "cmdb_eol_resource_saturation",
        "multicloud_account_finops",
        "core_platform_auth_ticket",
    ):
        assert k in keys

    assert "Server TLS Certificate" in grc._render_server_tls_cert_inventory_md(r181)
    assert "CISA KEV Due-Date" in grc._render_server_cve_kev_sla_md(r182)
    assert "CMDB Asset EOL" in grc._render_cmdb_eol_resource_saturation_md(r183)
    assert "Multi-Cloud Account Sync" in grc._render_multicloud_account_finops_md(r184)
    assert "Core Platform User Auth" in grc._render_core_platform_auth_ticket_md(r185)

    client = TestClient(main_mod.app)
    for path in (
        "/api/v1/compliance/server-tls-cert-inventory-audit",
        "/api/v1/compliance/server-cve-kev-sla-audit",
        "/api/v1/compliance/cmdb-eol-resource-saturation-audit",
        "/api/v1/compliance/multicloud-account-finops-audit",
        "/api/v1/compliance/core-platform-auth-ticket-audit",
    ):
        resp = client.get(path)
        assert resp.status_code in (401, 403), f"{path} returned {resp.status_code}"
