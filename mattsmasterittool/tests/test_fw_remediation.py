"""Offline fixture tests for Vendor-Native Firewall Remediation & Rollback Plan Generator."""
from __future__ import annotations


def test_all_six_vendors_generate_apply_verify_and_rollback():
    from app.p4.fw_remediation import VENDORS, generate_remediation_plan

    assert list(VENDORS.keys()) == sorted(VENDORS.keys())
    assert set(VENDORS.keys()) == {"f5", "fortigate", "iosxe", "junos", "mikrotik", "panos", "pfsense", "vyos"}

    sample_findings = [
        {"finding_id": "F-1", "finding_type": "overly_permissive", "severity": "critical", "rule_name": "ALLOW-ANY-10", "detail": "Any-to-any allow rule"},
        {"finding_id": "F-2", "finding_type": "missing_logging", "severity": "medium", "rule_name": "WEB-IN-20", "detail": "No session logging"},
        {"finding_id": "F-3", "finding_type": "weak_crypto", "severity": "high", "rule_name": "TUNNEL-HQ", "detail": "Weak IKE/TLS cipher"},
        {"finding_id": "F-4", "finding_type": "shadowed", "severity": "low", "rule_name": "OLD-RULE-30", "detail": "Shadowed by rule 10"},
    ]
    expected_tokens = {
        "panos": ("save config to", "load config from", "commit description"),
        "fortigate": ("execute backup config flash", "execute restore config flash", "set logtraffic all"),
        "pfsense": ("/cf/conf/backup/config-", "filter_configure()", "pfSsh.php playback reloadall"),
        "iosxe": ("copy running-config flash:", "configure replace flash:", "ip access-list extended"),
        "junos": ("configure exclusive", "commit confirmed 5", "rollback 1"),
        "f5": ("tmsh save sys ucs", "tmsh load sys ucs", "tmsh modify"),
        "mikrotik": ("/system backup save", "/system backup load", "/ip firewall filter"),
        "vyos": ("save /config/", "commit-confirm 5", "firewall ipv4 forward filter rule"),
    }

    for v, tokens in expected_tokens.items():
        plan = generate_remediation_plan(v, sample_findings, device_name=f"lab-{v}-01", change_ref="CHG-0680")
        assert plan["vendor"] == v
        assert plan["risk_level"] == "critical"
        assert plan["requires_cab"] is True
        assert plan["step_count"] == 4
        assert plan["remediation_steps"][0]["severity"] == "critical"
        combined = plan["full_apply_script"] + "\n" + plan["full_rollback_script"]
        for tok in tokens:
            assert tok in combined, f"Missing '{tok}' in {v} plan"
        assert "## Atomic Rollback Script" in plan["markdown_change_plan"]


def test_integration_with_rule_hygiene_and_netcfg_secdiff():
    from app.p4.fw_remediation import plan_from_config, plan_from_drift

    panos_cfg = """set rulebase security rules ALLOW-ALL from untrust to trust source any destination any service any action allow
set rulebase security rules ALLOW-SSH from untrust to trust source any destination 198.51.100.10/32 service tcp-22 action allow
"""
    p1 = plan_from_config("panos", panos_cfg, device_name="pa-edge-01", change_ref="CHG-0681")
    assert p1["source"] == "rule_hygiene"
    assert p1["step_count"] >= 2
    assert "set rulebase security rules ALLOW-ALL disabled yes" in p1["full_apply_script"]

    old_fgt = """config firewall policy
    edit 10
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "corp-net"
        set dstaddr "web-srv"
        set action accept
        set logtraffic all
    next
end
"""
    new_fgt = """config firewall policy
    edit 10
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
        set action accept
        set logtraffic disable
    next
end
"""
    p2 = plan_from_drift("fortigate", old_fgt, new_fgt, device_name="fgt-edge-01", change_ref="CHG-0682")
    assert p2["source"] == "netcfg_secdiff"
    assert p2["step_count"] >= 1
    assert "execute restore config flash" in p2["full_rollback_script"]


def test_cab_remediation_pack_zip_and_sha256sums():
    import hashlib
    import io
    import json
    import zipfile
    from app.p4.fw_remediation import build_remediation_pack_zip, plan_from_config

    panos_cfg = (
        "set rulebase security rules ALLOW-ALL from untrust to trust "
        "source any destination any service any action allow\n"
    )
    plan = plan_from_config("panos", panos_cfg, device_name="pa-edge/01", change_ref="CHG 0700")
    raw1, fn1, sha1 = build_remediation_pack_zip(plan)
    raw2, fn2, sha2 = build_remediation_pack_zip(plan)

    assert raw1 == raw2 and sha1 == sha2  # deterministic reproducible pack
    assert fn1 == "remediation-pack-panos-pa-edge-01-CHG-0700.zip"
    assert hashlib.sha256(raw1).hexdigest() == sha1

    with zipfile.ZipFile(io.BytesIO(raw1), "r") as zf:
        names = set(zf.namelist())
        expected = {
            "README-CAB.md",
            "plan.json",
            "01-precheck.txt",
            "02-apply.txt",
            "03-verify.txt",
            "04-rollback.txt",
            "SHA256SUMS.txt",
        }
        assert names == expected
        manifest = zf.read("SHA256SUMS.txt").decode("utf-8").strip().splitlines()
        assert len(manifest) == 6
        for line in manifest:
            digest, fname = line.split("  ", 1)
            assert hashlib.sha256(zf.read(fname)).hexdigest() == digest
        parsed = json.loads(zf.read("plan.json").decode("utf-8"))
        assert parsed["vendor"] == "panos"
        assert parsed["step_count"] >= 1


def test_pre_change_blast_radius_preview_and_cab_md():
    from app.p4.fw_remediation import plan_from_config

    panos_cfg = (
        "set rulebase security rules ALLOW-ALL from untrust to trust "
        "source any destination any service any action allow\n"
        "set rulebase security rules ALLOW-SSH from untrust to trust "
        "source any destination 198.51.100.10/32 service tcp-22 action allow\n"
    )
    plan = plan_from_config("panos", panos_cfg, device_name="pa-core-01", change_ref="CHG-0701")
    br = plan["blast_radius"]
    assert 0 <= br["blast_score"] <= 100
    assert br["blast_tier"] in ("high", "critical")
    assert br["session_impact"] in ("management_plane_risk", "existing_sessions_may_drop")
    assert br["affected_rule_count"] >= 2
    assert br["rollback_eta_minutes"] == 3
    assert "CAB Chair" in br["cab_signoffs_required"]
    assert "## Pre-Change Blast-Radius Preview" in plan["markdown_change_plan"]


def test_zero_trust_compliance_scorecard_and_8_vendor_samples():
    from app.p4.fw_remediation import SAMPLE_CONFIGS, VENDORS, plan_from_config

    assert set(SAMPLE_CONFIGS.keys()) == set(VENDORS.keys())
    for v, cfg in SAMPLE_CONFIGS.items():
        plan = plan_from_config(v, cfg, device_name=f"demo-{v}-01", change_ref="CHG-0710")
        sc = plan["compliance_scorecard"]
        assert sc["vendor"] == v
        assert 0 <= sc["score"] <= 100
        assert sc["grade"] in ("A", "B", "C", "D", "F")
        assert sc["total_controls"] == 4
        assert "## Zero-Trust Compliance Scorecard" in plan["markdown_change_plan"]


def test_compliance_scorecard_includes_mitre_attack_crosswalk():
    from app.p4.fw_remediation import compute_compliance_scorecard

    steps = [
        {"finding_id": "F1", "summary": "Overly broad any-any allow rule on untrust", "apply_commands": ["set status disable"]},
        {"finding_id": "F2", "summary": "SSH port 22 exposed on management interface", "apply_commands": []},
    ]
    sc = compute_compliance_scorecard("fortigate", steps, {"severity_breakdown": {"critical": 1, "high": 1}})
    assert "exposed_mitre_techniques" in sc
    assert "T1190" in sc["exposed_mitre_techniques"]
    assert "T1133" in sc["exposed_mitre_techniques"]
    assert all("mitre_attack" in c and isinstance(c["mitre_attack"], list) for c in sc["controls"])
