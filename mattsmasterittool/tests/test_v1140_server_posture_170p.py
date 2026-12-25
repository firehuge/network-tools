"""Tests for 170-Pillar Enterprise Server Posture Milestone (Pillars 166-170)."""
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
    from app.p4 import finproc, p2p, intel, capture, proposals, grc
    return main_mod, db, (finproc, p2p, intel, capture, proposals, grc)


def test_170p_milestone_auditors_and_rollup(tmp_path, monkeypatch):
    main_mod, db, (finproc, p2p, intel, capture, proposals, grc) = _boot(tmp_path, monkeypatch)

    db.ex("INSERT INTO fin_approvals(id,org_id,subject_kind,subject_id,decision,approver,esign_id) VALUES(1,1,'request',1,'Approved','',NULL)")
    db.ex("INSERT INTO fin_invoices(id,org_id,invoice_no,status,match_flags) VALUES(1,1,'INV-1','Received','price_mismatch')")
    db.ex("INSERT INTO fin_orders(id,org_id,po_number,status,issued_by,charge_code_id) VALUES(1,1,'PO-1','Issued','',NULL)")
    db.ex("INSERT INTO stock_disposals(id,asset_id,action,method,cert_ref,witness) VALUES(1,1,'wipe','purge','','')")

    db.ex("INSERT INTO fin_delegations(id,from_user,to_user,start,end,scope,max_amount,revoked_ts) VALUES(1,'svc-a','svc-b','2020-01-01','2020-02-01','all',NULL,'')")
    db.ex("INSERT INTO fin_attachments(id,request_id,subject_kind,subject_id,filename,sha256) VALUES(1,1,'request',1,'quote.pdf','')")
    db.ex("INSERT INTO fin_budget_lines(id,fy,cost_center,amount,owner,org_id) VALUES(1,2026,'CC-01',-500,'',1)")

    db.ex("INSERT INTO intel_entities(id,org_id,uei,legal_name,registration_status,expiration) VALUES(1,1,'UEI000000001','Example Corp','Expired','2020-01-01')")
    db.ex("INSERT INTO intel_feed_runs(id,org_id,source,status,sha256,ts) VALUES(1,1,'sam','failed','','2026-12-25')")
    db.ex("INSERT INTO intel_fx_rates_cache(record_date,country_currency_desc,currency,exchange_rate,fetched_ts) VALUES('2020-01-01','Euro','EUR',1.1,'2020-01-01')")

    db.ex("INSERT INTO capture_plans(id,framework_key,ctrl_id,title,who_role,renew_days) VALUES(999,'nist','ZZ-99','Account Review','',180)")
    db.ex("INSERT INTO capture_tasks(id,framework_key,ctrl_id,assignee,due,state,artifact_ids) VALUES(1,'nist','AC-2','','2020-01-01','open','[]')")
    db.ex("INSERT INTO capture_tasks(id,framework_key,ctrl_id,assignee,due,state,artifact_ids) VALUES(2,'nist','AU-2','svc-ops','2026-12-30','completed','[]')")

    db.ex("INSERT INTO bd_opps(id,org_id,number,name,stage,owner,due_ts) VALUES(1,1,'OPP-1','Cloud Modernization','Proposal','svc-ops','2020-01-01')")
    db.ex("INSERT INTO bd_requirements(id,opp_id,ref,req_type,response_status) VALUES(1,1,'L.1','Must','Not started')")
    db.ex("INSERT INTO bd_pricing(id,opp_id,description,qty,unit_cost) VALUES(1,1,'Labor',0,-10.0)")
    db.ex("INSERT INTO fin_customer_contracts(id,org_id,name,end_date,status) VALUES(1,1,'Core Ops Support','2020-01-01','Active')")

    r166 = finproc.audit_procurement_po_approval()
    r167 = p2p.audit_p2p_delegation_budget()
    r168 = intel.audit_entity_intel_feed_freshness()
    r169 = capture.audit_capture_plan_gate()
    r170 = proposals.audit_proposal_pipeline_pricing()

    assert r166["finding_count"] >= 4 and r166["score"] < 100
    assert r167["finding_count"] >= 4 and r167["score"] < 100
    assert r168["finding_count"] >= 4 and r168["score"] < 100
    assert r169["finding_count"] >= 4 and r169["score"] < 100
    assert r170["finding_count"] >= 4 and r170["score"] < 100

    rollup = grc.audit_enterprise_server_posture()
    assert len(rollup["pillars"]) >= 170
    keys = {p["key"] for p in rollup["pillars"]}
    for k in (
        "procurement_po_approval",
        "p2p_delegation_budget",
        "entity_intel_feed_freshness",
        "capture_plan_gate",
        "proposal_pipeline_pricing",
    ):
        assert k in keys

    assert "Procurement, PO Approval" in finproc._render_procurement_po_approval_md(r166)
    assert "Procure-to-Pay Delegation" in p2p._render_p2p_delegation_budget_md(r167)
    assert "SAM.gov Entity" in intel._render_entity_intel_feed_md(r168)
    assert "Control Evidence Capture" in capture._render_capture_plan_gate_md(r169)
    assert "Proposal Pipeline" in proposals._render_proposal_pipeline_pricing_md(r170)

    client = TestClient(main_mod.app)
    for path in (
        "/api/v1/compliance/procurement-po-approval-audit",
        "/api/v1/compliance/p2p-delegation-budget-audit",
        "/api/v1/compliance/entity-intel-feed-freshness-audit",
        "/api/v1/compliance/capture-plan-gate-audit",
        "/api/v1/compliance/proposal-pipeline-pricing-audit",
    ):
        resp = client.get(path)
        assert resp.status_code in (401, 403), f"{path} returned {resp.status_code}"
