"""Tests for 175-Pillar Enterprise Server Posture Milestone (Pillars 171-175)."""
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
    from app.p4 import bdcapture, kcontracts, opportunity_radar, pricing, propcontent, grc
    return main_mod, db, (bdcapture, kcontracts, opportunity_radar, pricing, propcontent, grc)


def test_175p_milestone_auditors_and_rollup(tmp_path, monkeypatch):
    main_mod, db, (bdcapture, kcontracts, opportunity_radar, pricing, propcontent, grc) = _boot(tmp_path, monkeypatch)

    db.ex("INSERT INTO bd_gates(id,opp_id,gate,decision,signer,esign_id) VALUES(1,1,'Gate-2','Go','',NULL)")
    db.ex("INSERT INTO bd_feed_runs(id,ts,status,sha256) VALUES(1,'2026-12-25','failed','')")
    db.ex("INSERT INTO bd_vehicles(id,name,contract_no,ordering_end) VALUES(1,'Legacy GWAC','GS-00-0001','2020-01-01')")

    db.ex("INSERT INTO k_clins(id,contract_id,clin,ceiling,funded) VALUES(1,1,'0001',0,0)")
    db.ex("INSERT INTO k_mods(id,contract_id,mod_no,doc_sha256) VALUES(1,1,'P00001','')")
    db.ex("INSERT INTO k_options(id,contract_id,period,exercise_by,status) VALUES(1,1,'Option 1','2020-01-01','Pending')")
    db.ex("INSERT INTO k_cpars(id,contract_id,period,due,status) VALUES(1,1,'Base','2020-01-01','Open')")

    db.ex("INSERT INTO opp_radar_sources(id,org_id,name,provider,endpoint_url,created_at) VALUES(999,1,'Legacy Feed','Portal','http://192.0.2.10/feed','2026-12-25')")
    db.ex("INSERT INTO opp_radar_watchlists(id,org_id,name,naics_codes,keywords,created_at,updated_at) VALUES(999,1,'Unscoped Watch','','','2026-12-25','2026-12-25')")

    db.ex("INSERT INTO price_models(id,org_id,opp_id,name,rate_set_id) VALUES(1,1,1,'Unbound Model',NULL)")
    db.ex("INSERT INTO price_lcats(id,org_id,name,direct_rate_low,direct_rate_high) VALUES(999,1,'Bad LCAT','150','100')")
    db.ex("INSERT INTO teaming(id,org_id,partner_uei,partner_name,workshare_pct) VALUES(1,1,'','Example Partner','120')")
    db.ex("INSERT INTO price_bls_cpi_cache(series_id,fetched_ts) VALUES('CUUR0000SA0','2020-01-01')")

    db.ex("INSERT INTO key_personnel(id,org_id,person_id,role,allocation_pct,commitment_letter_ref) VALUES(1,1,1,'Program Manager',150,'')")
    db.ex("INSERT INTO lib_items(id,org_id,title,owner) VALUES(1,1,'Security Architecture Boilerplate','')")
    db.ex("INSERT INTO pp_refs(id,org_id,contract_ref,title,customer_name) VALUES(1,1,'','Zero Trust Rollout','')")

    r171 = bdcapture.audit_bd_capture_gate_feed()
    r172 = kcontracts.audit_contract_clin_mod_cpars()
    r173 = opportunity_radar.audit_opportunity_radar_feed()
    r174 = pricing.audit_pricing_model_boe_freshness()
    r175 = propcontent.audit_proposal_content_key_personnel()

    assert r171["finding_count"] >= 4 and r171["score"] < 100
    assert r172["finding_count"] >= 4 and r172["score"] < 100
    assert r173["finding_count"] >= 2 and r173["score"] < 100
    assert r174["finding_count"] >= 4 and r174["score"] < 100
    assert r175["finding_count"] >= 4 and r175["score"] < 100

    rollup = grc.audit_enterprise_server_posture()
    assert len(rollup["pillars"]) >= 175
    keys = {p["key"] for p in rollup["pillars"]}
    for k in (
        "bd_capture_gate_feed",
        "contract_clin_mod_cpars",
        "opportunity_radar_feed",
        "pricing_model_boe_freshness",
        "proposal_content_key_personnel",
    ):
        assert k in keys

    assert "BD Capture Gate" in bdcapture._render_bd_capture_gate_feed_md(r171)
    assert "Contract CLIN Funding" in kcontracts._render_contract_clin_mod_cpars_md(r172)
    assert "Opportunity Radar" in opportunity_radar._render_opportunity_radar_feed_md(r173)
    assert "Pricing Model Indirect-Rate" in pricing._render_pricing_model_boe_freshness_md(r174)
    assert "Proposal Content Library" in propcontent._render_proposal_content_key_personnel_md(r175)

    client = TestClient(main_mod.app)
    for path in (
        "/api/v1/compliance/bd-capture-gate-feed-audit",
        "/api/v1/compliance/contract-clin-mod-cpars-audit",
        "/api/v1/compliance/opportunity-radar-feed-audit",
        "/api/v1/compliance/pricing-model-boe-freshness-audit",
        "/api/v1/compliance/proposal-content-key-personnel-audit",
    ):
        resp = client.get(path)
        assert resp.status_code in (401, 403), f"{path} returned {resp.status_code}"
