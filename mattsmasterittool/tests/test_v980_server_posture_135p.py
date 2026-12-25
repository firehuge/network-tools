"""Tests for 135-Pillar Enterprise Server Posture Milestone (Pillars 131-135)."""
from __future__ import annotations

import importlib


def _boot(tmp_path, monkeypatch):
    monkeypatch.setenv("ITOPS_DB", str(tmp_path / "mmit135.db"))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    monkeypatch.setenv("ITOPS_P4", "0")
    import app.db as db
    import app.main  # noqa: F401
    import app.p4.cisco_dnac as cisco_dnac
    import app.p4.juniper_mist as juniper_mist
    import app.p4.meraki as meraki
    import app.p4.fwretrieve as fwretrieve
    import app.p4.panos_upgrade as panos_upgrade
    import app.p4.grc as grc

    importlib.reload(db)
    db.init()
    for mod in (cisco_dnac, juniper_mist, meraki, fwretrieve, panos_upgrade, grc):
        importlib.reload(mod)
        if hasattr(mod, "init"):
            mod.init()
    return db, (cisco_dnac, juniper_mist, meraki, fwretrieve, panos_upgrade, grc)


def test_135_pillar_server_posture_milestone(tmp_path, monkeypatch):
    db, (cisco_dnac, juniper_mist, meraki, fwretrieve, panos_upgrade, grc) = _boot(tmp_path, monkeypatch)

    # Pillar 131: cisco_dnac
    db.ex("INSERT INTO cisco_connections(kind, scope_key, enabled, base_url, verify_tls, last_test_ok) VALUES ('dnac', 'dnac-1', 1, 'https://192.0.2.101', 0, 0)", ())
    db.ex("INSERT INTO cisco_devices(conn_id, remote_id, asset_id, name, present) VALUES (1, 'c1', NULL, 'cat9300-01', 1)", ())

    # Pillar 132: juniper_mist
    db.ex("INSERT INTO mist_connections(scope_key, enabled, region, base_url, verify_tls, last_test_ok) VALUES ('mist-1', 1, 'us', 'https://192.0.2.102', 0, 0)", ())
    db.ex("INSERT INTO mist_devices(conn_id, remote_id, asset_id, name, present) VALUES (1, 'm1', NULL, 'ap45-01', 1)", ())

    # Pillar 133: meraki
    db.ex("INSERT INTO mk_connections(scope_key, enabled, base_url, last_test_ok) VALUES ('mk-1', 1, 'https://192.0.2.103', 0)", ())
    db.ex("INSERT INTO mk_devices(conn_id, serial, name, model, status, eox_status, present) VALUES (1, 'Q2XX-1111', 'mr36-01', 'MR36', 'offline', 'eol', 1)", ())

    # Pillar 134: fwretrieve
    db.ex("INSERT INTO fw_retrievals(asset_id, vendor, method, status, error, sha) VALUES (1, 'paloalto', 'api', 'failed', 'timeout', '')", ())
    db.ex("INSERT INTO fw_retrievals(asset_id, vendor, method, status, error, sha) VALUES (2, 'fortinet', 'api', 'completed', '', '')", ())

    # Pillar 135: panos_upgrade
    db.ex("INSERT INTO network_patch_exec(plan_id, mode, target_version, status, preflight_json, error) VALUES (1, 'live', '11.2.4', 'failed', '{}', 'ha sync fail')", ())

    r131 = cisco_dnac.audit_cisco_dnac_sync_hygiene(top_n=10)
    assert r131["summary"]["tls_verify_disabled"] == 1
    assert r131["summary"]["failed_test_connections"] == 1
    assert r131["summary"]["unlinked_devices"] == 1
    assert r131["score"] <= 50

    r132 = juniper_mist.audit_juniper_mist_sync_hygiene(top_n=10)
    assert r132["summary"]["tls_verify_disabled"] == 1
    assert r132["summary"]["failed_test_connections"] == 1
    assert r132["summary"]["unlinked_devices"] == 1
    assert r132["score"] <= 50

    r133 = meraki.audit_meraki_fleet_sync_hygiene(top_n=10)
    assert r133["summary"]["failed_test_connections"] == 1
    assert r133["summary"]["offline_devices"] == 1
    assert r133["summary"]["eox_devices"] == 1
    assert r133["score"] <= 55

    r134 = fwretrieve.audit_fw_retrieval_freshness(top_n=10)
    assert r134["summary"]["failed_retrievals"] == 1
    assert r134["summary"]["missing_sha_retrievals"] == 1
    assert r134["score"] <= 70

    r135 = panos_upgrade.audit_fw_upgrade_exec_hygiene(top_n=10)
    assert r135["summary"]["failed_executions"] == 1
    assert r135["summary"]["missing_preflight_executions"] == 1
    assert r135["score"] <= 60

    rollup = grc.audit_enterprise_server_posture(top_n=10)
    keys = {p["key"] for p in rollup["pillars"]}
    assert len(keys) >= 135
    for k in (
        "cisco_dnac_sync_hygiene",
        "juniper_mist_sync_hygiene",
        "meraki_fleet_sync_hygiene",
        "fw_retrieval_freshness",
        "fw_upgrade_exec_hygiene",
    ):
        assert k in keys
