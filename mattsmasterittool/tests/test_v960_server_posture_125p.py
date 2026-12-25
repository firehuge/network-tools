"""Tests for 125-Pillar Enterprise Server Posture Milestone (Pillars 121-125)."""
from __future__ import annotations

import importlib
from datetime import datetime, timedelta, timezone


def _boot(tmp_path, monkeypatch):
    monkeypatch.setenv("ITOPS_DB", str(tmp_path / "mmit125.db"))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    monkeypatch.setenv("ITOPS_P4", "0")
    import app.db as db
    import app.p4.crosswalks as crosswalks
    import app.p4.csf as csf
    import app.p4.flows as flows
    import app.p4.ipsec as ipsec
    import app.p4.vendor_diag as vendor_diag
    import app.p4.grc as grc

    importlib.reload(db)
    db.init()
    for mod in (crosswalks, csf, flows, ipsec, vendor_diag, grc):
        importlib.reload(mod)
        if hasattr(mod, "init"):
            mod.init()
    return db, (crosswalks, csf, flows, ipsec, vendor_diag, grc)


def test_125_pillar_server_posture_milestone(tmp_path, monkeypatch):
    db, (crosswalks, csf, flows, ipsec, vendor_diag, grc) = _boot(tmp_path, monkeypatch)
    now = datetime.now(timezone.utc)
    stale_iso = (now - timedelta(hours=48)).isoformat()

    # Pillar 121: crosswalks
    db.ex("INSERT INTO crosswalk_attestations(org_id, kind, pack_key, req_id, status, evidence_sha256, expires) VALUES (1, 'std', 'soc2', 'CC6.1', 'pass', '', '2020-01-01')", ())
    db.ex("INSERT INTO crosswalk_attestations(org_id, kind, pack_key, req_id, status, evidence_sha256, expires) VALUES (1, 'std', 'soc2', 'CC7.2', 'gap', '', '2030-01-01')", ())

    # Pillar 122: csf
    db.ex("INSERT INTO csf_profile(org_id, csf_id, current_state, target_state, tier, updated_by) VALUES (1, 'PR.AA-01', 'Tier-1', 'Tier-3', '1', '')", ())
    db.ex("INSERT INTO csf_profile(org_id, csf_id, current_state, target_state, tier, updated_by) VALUES (1, 'DE.CM-01', 'Tier-2', '', '2', 'svc-ops')", ())

    # Pillar 123: flows
    db.ex("INSERT INTO flow_exporters(ip, kind, last_seen, packets, asset_id) VALUES ('192.0.2.90', 'netflow9', ?, 0, NULL)", (stale_iso,))

    # Pillar 124: ipsec
    db.ex("INSERT INTO ipsec_tunnels(org_id, name, status, ike_version, phase1_enc, phase1_dh, phase2_enc) VALUES (1, 'Legacy-Branch-VPN', 'down', 'IKEv1', '3des', '2', '3des')", ())

    # Pillar 125: vendor_diag
    db.ex("INSERT INTO vendor_case_diag(case_id, asset_id, vendor_kind, filename, file_path, sha256, size_bytes, created_by, created_at) VALUES (1, 1, 'linux', 'diag.tgz', '/tmp/diag.tgz', '', 0, '', ?)", (now.isoformat(),))

    r121 = crosswalks.audit_crosswalk_attestation_currency(top_n=10)
    assert r121["summary"]["expired_attestations"] == 1
    assert r121["summary"]["requirement_gaps"] == 1
    assert r121["summary"]["missing_evidence_hash"] == 1
    assert r121["score"] <= 60

    r122 = csf.audit_nist_csf_profile_gap(top_n=10)
    assert r122["summary"]["below_target_entries"] == 1
    assert r122["summary"]["missing_target_entries"] == 1
    assert r122["summary"]["unattributed_entries"] == 1
    assert r122["score"] <= 65

    r123 = flows.audit_flow_exporter_hygiene(top_n=10)
    assert r123["summary"]["unlinked_exporters"] == 1
    assert r123["summary"]["stale_exporters"] == 1
    assert r123["summary"]["zero_packet_exporters"] == 1
    assert r123["score"] <= 65

    r124 = ipsec.audit_ipsec_tunnel_hygiene(top_n=10)
    assert r124["summary"]["legacy_ikev1_tunnels"] == 1
    assert r124["summary"]["weak_cipher_tunnels"] == 1
    assert r124["summary"]["weak_dh_tunnels"] == 1
    assert r124["summary"]["down_tunnels"] == 1
    assert r124["score"] <= 35

    r125 = vendor_diag.audit_vendor_diag_bundle_hygiene(top_n=10)
    assert r125["summary"]["missing_sha256"] == 1
    assert r125["summary"]["empty_bundles"] == 1
    assert r125["summary"]["unattributed_bundles"] == 1
    assert r125["score"] <= 55

    rollup = grc.audit_enterprise_server_posture(top_n=10)
    keys = {p["key"] for p in rollup["pillars"]}
    assert len(keys) == 125
    for k in (
        "crosswalk_attestation_currency",
        "nist_csf_profile_gap",
        "flow_exporter_hygiene",
        "ipsec_tunnel_hygiene",
        "vendor_diag_bundle_hygiene",
    ):
        assert k in keys
