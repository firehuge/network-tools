"""Tests for 160-Pillar Enterprise Server Posture Milestone (Pillars 156-160)."""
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
    from app.p4 import vulnscan, rbac, poam, policy_diff, net_intel, grc
    return main_mod, db, (vulnscan, rbac, poam, policy_diff, net_intel, grc)


def test_160p_milestone_auditors_and_rollup(tmp_path, monkeypatch):
    main_mod, db, (vulnscan, rbac, poam, policy_diff, net_intel, grc) = _boot(tmp_path, monkeypatch)

    db.ex("INSERT INTO vs_targets(id,host,cred_id,enabled,last_scan,last_status,pkg_count) VALUES(1,'192.0.2.10',NULL,1,'2020-01-01','failed',12)")
    db.ex("INSERT INTO vs_findings(id,target_id,cve,pkg,cvss,kev,status) VALUES(1,1,'CVE-2026-0001','openssl',9.8,1,'Open')")
    db.ex("INSERT INTO vs_runs(id,started,finished,targets,ok,failed) VALUES(1,'2026-12-25','2026-12-25',1,0,1)")

    db.ex("INSERT INTO rbac_assign(username,template_key,scope_mode,source,ts,by_user) VALUES('svc-ops','missing_tmpl','org','manual','2026-12-25','')")
    db.ex("INSERT INTO rbac_idp_map(idp_group,template_key,ts,by_user,org_id,scope) VALUES('grp-ops','missing_tmpl','2026-12-25','admin',NULL,'')")

    db.ex("INSERT INTO poam_plans(id,org_id,system_name,date_last_update,issm_name,issm_email) VALUES(1,1,'Core Infra','2020-01-01','','')")
    db.ex("INSERT INTO poam_items(id,plan_id,org_id,item_key,poc,scheduled_completion,risk_level,status) VALUES(1,1,1,'POAM-1','','2020-01-01','High','Ongoing')")

    db.ex("INSERT INTO policy_diff_runs(run_id,org_id,device_name,vendor,verdict,new_exposures_count,new_regressions_count,risk_delta,baseline_sha256,candidate_sha256,created_at) VALUES('run-1',1,'edge-fw-01','panos','fail',2,1,15,'','','2026-12-25')")

    db.ex("INSERT INTO net_intel_rpki_cache(asn,prefix,status,checked_at) VALUES(64512,'198.51.100.0/24','invalid','2020-01-01')")
    db.ex("INSERT INTO net_intel_cloud_prefixes(provider,cidr,updated_at) VALUES('aws','203.0.113.0/24','2020-01-01')")
    db.ex("INSERT INTO net_intel_domain_posture_cache(domain,dnssec_valid,dmarc_policy,checked_at) VALUES('example.test',0,'none','2026-12-25')")

    r156 = vulnscan.audit_vulnscan_fleet_hygiene()
    r157 = rbac.audit_rbac_template_idp_governance()
    r158 = poam.audit_poam_milestone_slippage()
    r159 = policy_diff.audit_policy_diff_drift()
    r160 = net_intel.audit_net_intel_cache_freshness()

    assert r156["finding_count"] >= 4 and r156["score"] < 100
    assert r157["finding_count"] >= 3 and r157["score"] < 100
    assert r158["finding_count"] >= 3 and r158["score"] < 100
    assert r159["finding_count"] >= 4 and r159["score"] < 100
    assert r160["finding_count"] >= 3 and r160["score"] < 100

    rollup = grc.audit_enterprise_server_posture()
    assert len(rollup["pillars"]) == 160
    keys = {p["key"] for p in rollup["pillars"]}
    for k in (
        "vulnscan_fleet_hygiene",
        "rbac_template_idp_governance",
        "poam_milestone_slippage",
        "policy_diff_drift",
        "net_intel_cache_freshness",
    ):
        assert k in keys

    assert "Vulnerability Scanner Fleet" in vulnscan._render_vulnscan_fleet_md(r156)
    assert "RBAC Template" in rbac._render_rbac_template_idp_md(r157)
    assert "POA&M Plan" in poam._render_poam_slippage_md(r158)
    assert "Policy Diff" in policy_diff._render_policy_diff_drift_md(r159)
    assert "Network & Cloud Prefix" in net_intel._render_net_intel_freshness_md(r160)

    client = TestClient(main_mod.app)
    for path in (
        "/api/v1/compliance/vulnscan-fleet-hygiene-audit",
        "/api/v1/compliance/rbac-template-idp-governance-audit",
        "/api/v1/compliance/poam-milestone-slippage-audit",
        "/api/v1/compliance/policy-diff-drift-audit",
        "/api/v1/compliance/net-intel-cache-freshness-audit",
    ):
        resp = client.get(path)
        assert resp.status_code in (401, 403), f"{path} returned {resp.status_code}"
