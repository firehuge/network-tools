"""Tests for 165-Pillar Enterprise Server Posture Milestone (Pillars 161-165)."""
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
    from app.p4 import pm, report_builder, ocr, timekeep, hr, grc
    return main_mod, db, (pm, report_builder, ocr, timekeep, hr, grc)


def test_165p_milestone_auditors_and_rollup(tmp_path, monkeypatch):
    main_mod, db, (pm, report_builder, ocr, timekeep, hr, grc) = _boot(tmp_path, monkeypatch)

    db.ex("INSERT INTO pm_raid(id,project_id,kind,title,owner,status,probability,impact,score,mitigation,due) VALUES(1,1,'Risk','Core outage','','Open',5,4,20,'','2020-01-01')")
    db.ex("INSERT INTO pm_gates(task_id,project_id,kind,status,signed_by,esign_id) VALUES(1,1,'stage','Approved','',NULL)")

    db.ex("INSERT INTO custom_reports(id,org_id,name,base_entity,columns_json,visibility,allowed_roles_json,created_by,created_at,updated_at) VALUES(1,1,'All People Dump','people','[]','public','[]','svc-ops','2020-01-01','2020-01-01')")

    db.ex("INSERT INTO ocr_results(id,src_kind,src_id,state,reason) VALUES(1,'attachment',10,'failed','corrupt')")
    db.ex("INSERT INTO ocr_support(id,subject_kind,subject_ref,inputs_sha256,verdict) VALUES(1,'control','AC-2','','fail')")

    db.ex("INSERT INTO ts_sheets(id,username,period_start,period_end,status,certified_esign_id,approved_esign_id,approver) VALUES(1,'svc-ops','2020-01-01','2020-01-15','Approved',NULL,NULL,'')")
    db.ex("INSERT INTO ts_sheets(id,username,period_start,period_end,status) VALUES(2,'svc-ops','2020-01-16','2020-01-31','Open')")
    db.ex("INSERT INTO ts_entries(id,sheet_id,username,day,hours,entered_ts,late_reason) VALUES(1,1,'svc-ops','2020-01-02',25.0,'2020-01-10','')")

    db.ex("INSERT INTO hr_cases(id,case_no,requester,category,status,assigned_hr,effective_date,it_ticket_id,updated) VALUES(1,'HR-1','svc-ops','offboarding','Open','','2020-01-01',NULL,'2020-01-01')")

    r161 = pm.audit_program_delivery_raid()
    r162 = report_builder.audit_custom_report_builder()
    r163 = ocr.audit_ocr_pipeline_integrity()
    r164 = timekeep.audit_timekeeping_approval_integrity()
    r165 = hr.audit_hr_case_sla_hygiene({"username": "svc-hr", "group_list": ["HR"]})

    assert r161["finding_count"] >= 3 and r161["score"] < 100
    assert r162["finding_count"] >= 3 and r162["score"] < 100
    assert r163["finding_count"] >= 3 and r163["score"] < 100
    assert r164["finding_count"] >= 3 and r164["score"] < 100
    assert r165["finding_count"] >= 3 and r165["score"] < 100

    rollup = grc.audit_enterprise_server_posture()
    assert len(rollup["pillars"]) >= 165
    keys = {p["key"] for p in rollup["pillars"]}
    for k in (
        "program_delivery_raid",
        "custom_report_builder",
        "ocr_pipeline_integrity",
        "timekeeping_approval_integrity",
    ):
        assert k in keys

    assert "hr_case_sla_hygiene" not in keys

    assert "Program Delivery Gates" in pm._render_program_delivery_raid_md(r161)
    assert "Custom Report Builder" in report_builder._render_custom_report_builder_md(r162)
    assert "Document OCR Pipeline" in ocr._render_ocr_pipeline_integrity_md(r163)
    assert "Timekeeping Certification" in timekeep._render_timekeeping_approval_md(r164)
    assert "HR Case SLA" in hr._render_hr_case_sla_md(r165)

    client = TestClient(main_mod.app)
    for path in (
        "/api/v1/compliance/program-delivery-raid-audit",
        "/api/v1/compliance/custom-report-builder-audit",
        "/api/v1/compliance/ocr-pipeline-integrity-audit",
        "/api/v1/compliance/timekeeping-approval-integrity-audit",
        "/api/v1/compliance/hr-case-sla-hygiene-audit",
    ):
        resp = client.get(path)
        assert resp.status_code in (401, 403), f"{path} returned {resp.status_code}"
