"""Unit tests for Zero-Trust Policy-as-Code & Identity-Aware Micro-Perimeter Auditor."""
import pytest
from app.p4 import fw_zero_trust_segmentation_policy as ZTP


def test_zt_policy_hardened_and_open():
    good = ZTP.audit_zero_trust_segmentation_policy(
        "package net.zt\n"
        "default allow = false\n"
        "# workload-identity spiffe-id mtls short-lived\n"
        "# continuous-verification risk-score dynamic-quarantine\n"
        "# gitops policy-as-code opa test drift-check\n"
        "# decision-log siem soar\n"
    )
    assert good["vendor"] == "opa_rego"
    assert good["zt_policy_score"] == 100
    assert good["zt_policy_grade"] == "A"
    assert good["nist_800_207_ready"] is True

    bad = ZTP.audit_zero_trust_segmentation_policy("default allow = true\npermit ip any any\n")
    assert bad["nist_800_207_ready"] is False
    assert bad["zt_policy_score"] == 0
    assert bad["zt_policy_grade"] == "F"
    md = ZTP.render_zero_trust_segmentation_policy_markdown(bad)
    assert "800-207" in md
    assert "explicit_default_deny_zero_implicit_trust" in md


def test_zt_policy_empty_raises():
    with pytest.raises(ValueError):
        ZTP.audit_zero_trust_segmentation_policy(" ")
