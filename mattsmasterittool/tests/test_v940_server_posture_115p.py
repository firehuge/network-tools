"""Tests for 115-Pillar Enterprise Server Posture Milestone (Pillars 111-115)."""
from __future__ import annotations

import importlib
from datetime import datetime, timezone


def _boot(tmp_path, monkeypatch):
    monkeypatch.setenv("ITOPS_DB", str(tmp_path / "mmit115.db"))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    monkeypatch.setenv("ITOPS_P4", "0")
    import app.db as db
    import app.p4.netbox as netbox
    import app.p4.licenses as licenses
    import app.p4.itil_iso20k as itil_iso20k
    import app.p4.pathtrace as pathtrace
    import app.p4.netpatch as netpatch
    import app.p4.grc as grc

    importlib.reload(db)
    db.init()
    for mod in (netbox, licenses, itil_iso20k, pathtrace, netpatch, grc):
        importlib.reload(mod)
        if hasattr(mod, "init"):
            mod.init()
    return db, (netbox, licenses, itil_iso20k, pathtrace, netpatch, grc)


def test_115_pillar_server_posture_milestone(tmp_path, monkeypatch):
    db, (netbox, licenses, itil_iso20k, pathtrace, netpatch, grc) = _boot(tmp_path, monkeypatch)
    now_iso = datetime.now(timezone.utc).isoformat()

    # Pillar 111: netbox
    db.ex("INSERT INTO netbox_connections(scope_key, enabled, base_url, verify_tls, last_test_ok, last_sync_ts) VALUES ('nb-prod', 1, 'https://192.0.2.50', 0, 0, '')", ())
    db.ex("INSERT INTO netbox_devices(conn_id, remote_id, asset_id, name, site_name, primary_ip, present) VALUES (1, 'dev-1', NULL, 'srv-edge-01', 'dc1', '192.0.2.51', 1)", ())

    # Pillar 112: licenses
    db.ex("INSERT INTO sam_products(name, publisher, prohibited) VALUES ('LegacyUnapprovedApp', 'ExampleVendor', 1)", ())
    db.ex("INSERT INTO sam_entitlements(product_id, qty, vendor, end_date) VALUES (1, 0, 'ExampleVendor', '2020-01-01')", ())

    # Pillar 113: itil_iso20k
    db.ex("INSERT INTO itil_iso20k_assessments(org_id, framework, item_code, status_override, auditor_notes, owner_group, updated_by, updated_at) VALUES (1, 'ISO20000', 'Clause-8.2', 'gap', '', '', 'svc-ops', ?)", (now_iso,))

    # Pillar 114: pathtrace
    db.ex("INSERT INTO path_traces(org_id, name, source_cidr, dest_ip, dest_port, status, spof_count, has_ha) VALUES (1, 'App-to-DB', '192.0.2.0/24', '198.51.100.10', 5432, 'blocked', 2, 0)", ())

    # Pillar 115: netpatch
    db.ex("INSERT INTO network_patch_plans(org_id, asset_id, vendor, target_version, change_id, status, blocked_reason, rollback_notes) VALUES (1, 1, 'linux', '9.5', NULL, 'blocked', 'maint window missed', '')", ())
    db.ex("INSERT INTO network_patch_plans(org_id, asset_id, vendor, target_version, change_id, status, blocked_reason, rollback_notes) VALUES (1, 2, 'linux', '9.5', NULL, 'planned', '', '')", ())

    r111 = netbox.audit_netbox_sync_hygiene(top_n=10)
    assert r111["summary"]["tls_verify_disabled"] == 1
    assert r111["summary"]["failed_test_connections"] == 1
    assert r111["summary"]["unlinked_devices"] == 1
    assert r111["score"] <= 50

    r112 = licenses.audit_sam_license_compliance(top_n=10)
    assert r112["summary"]["prohibited_products"] == 1
    assert r112["summary"]["expired_entitlements"] == 1
    assert r112["summary"]["zero_qty_entitlements"] == 1
    assert r112["score"] <= 60

    r113 = itil_iso20k.audit_iso20k_service_readiness(top_n=10)
    assert r113["summary"]["control_gaps"] == 1
    assert r113["summary"]["unowned_items"] == 1
    assert r113["summary"]["undocumented_overrides"] == 1
    assert r113["score"] <= 70

    r114 = pathtrace.audit_path_trace_spof_resilience(top_n=10)
    assert r114["summary"]["traces_with_spof"] == 1
    assert r114["summary"]["traces_without_ha"] == 1
    assert r114["summary"]["blocked_or_error_traces"] == 1
    assert r114["score"] <= 65

    r115 = netpatch.audit_infra_patch_plan_hygiene(top_n=10)
    assert r115["summary"]["blocked_or_failed_plans"] == 1
    assert r115["summary"]["missing_rollback_notes"] == 1
    assert r115["summary"]["missing_change_ticket"] == 1
    assert r115["score"] <= 65

    rollup = grc.audit_enterprise_server_posture(top_n=10)
    keys = {p["key"] for p in rollup["pillars"]}
    assert len(keys) == 115
    for k in (
        "netbox_sync_hygiene",
        "sam_license_compliance",
        "iso20k_service_readiness",
        "path_trace_spof_resilience",
        "infra_patch_plan_hygiene",
    ):
        assert k in keys
