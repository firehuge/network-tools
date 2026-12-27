"""Tests for Firewall v3110 (FWV196A-FWV196D) — Live RIPE Stat Prefix-Size-Dist + Unleash/Appsmith/LimeSurvey FW auditors."""
from __future__ import annotations

import asyncio

from app.p4 import (
    fw_enterprise_appsmith_budibase_tooljet_lowcode_app_fw_auditor as m_lcab,
    fw_enterprise_limesurvey_formbricks_typebot_heyform_forms_fw_auditor as m_form,
    fw_enterprise_ripe_prefix_size_deagg_fw_auditor as m_pszd,
    fw_enterprise_unleash_flagsmith_growthbook_flipt_flags_fw_auditor as m_flag,
)


def test_fwv196a_ripe_prefix_size_dist_offline_pass_and_deagg() -> None:
    res_ok = m_pszd.audit_policy({
        "asn": "AS64512",
        "max_v4_slash24_pct": 80.0,
        "require_ipv6": True,
        "live": False,
        "snapshot": {
            "ipv4": [{"size": 20, "count": 4}, {"size": 24, "count": 2}],
            "ipv6": [{"size": 32, "count": 1}, {"size": 48, "count": 2}],
        },
    })
    assert res_ok["status"] == "pass"
    assert res_ok["ipv4_total_prefixes"] == 6
    assert res_ok["ipv6_total_prefixes"] == 3

    res_bad = m_pszd.audit_policy({
        "asn": "AS64513",
        "max_v4_slash24_pct": 70.0,
        "require_ipv6": True,
        "live": False,
        "snapshot": {
            "ipv4": [{"size": 24, "count": 9}, {"size": 22, "count": 1}],
            "ipv6": [],
        },
    })
    assert res_bad["status"] == "fail"
    assert {"PSZD-03", "PSZD-04"}.issubset({f["check_id"] for f in res_bad["findings"]})


def test_fwv196a_ripe_prefix_size_dist_live_as13335() -> None:
    res = m_pszd.audit_policy({
        "asn": "AS13335",
        "max_v4_slash24_pct": 98.0,
        "require_ipv6": True,
        "live": True,
    })
    assert res["live_queried"] is True
    assert res["asn"] == "AS13335"
    assert res["ipv4_total_prefixes"] >= 100
    assert res["ipv6_total_prefixes"] >= 10
    assert res["status"] == "pass"
    assert "FWV196A" in m_pszd.render_markdown(res)


def test_fwv196b_unleash_flags_fw_auditor() -> None:
    bad = (
        "rule f1 from untrust to flag-tier service unleash action allow log-end no\n"
        "rule f2 from flag-tier to mgmt-vlan action allow\n"
        "rule f3 from user-vlan to flag-db service postgres-5432 action allow\n"
        "rule f4 from flag-tier to untrust destination any action allow\n"
        "rule f5 from user-vlan to flag-tier service unleash-http action allow\n"
    )
    res_bad = m_flag.audit_policy({"device": "fw-flag-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_flag.audit_policy({"device": "fw-flag-01", "config_text": "rule ok from sso-vpn to flag-tier service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv196c_appsmith_lowcode_fw_auditor() -> None:
    bad = (
        "rule b1 from untrust to lowcode-tier service appsmith action allow log-end no\n"
        "rule b2 from lowcode-tier to mgmt-vlan action allow\n"
        "rule b3 from user-vlan to lowcode-db service mongo-27017 action allow\n"
        "rule b4 from lowcode-tier to untrust destination any action allow\n"
        "rule b5 from user-vlan to lowcode-tier service appsmith-http action allow\n"
    )
    res_bad = m_lcab.audit_policy({"device": "fw-lcab-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_lcab.audit_policy({"device": "fw-lcab-01", "config_text": "rule ok from sso-vpn to lowcode-tier service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_fwv196d_limesurvey_forms_fw_auditor() -> None:
    bad = (
        "rule s1 from untrust to forms-dmz service limesurvey-admin action allow log-end no\n"
        "rule s2 from forms-dmz to mgmt-vlan action allow\n"
        "rule s3 from user-vlan to forms-db service mysql-3306 action allow\n"
        "rule s4 from forms-dmz to untrust destination any action allow\n"
        "rule s5 from user-vlan to forms-dmz service limesurvey-http action allow\n"
    )
    res_bad = m_form.audit_policy({"device": "fw-form-01", "config_text": bad})
    assert res_bad["status"] == "fail"
    assert res_bad["failed_checks"] == 6
    assert res_bad["score"] == 0

    res_ok = m_form.audit_policy({"device": "fw-form-01", "config_text": "rule ok from waf-proxy to forms-dmz service https-443 action allow log-end yes"})
    assert res_ok["status"] == "pass"
    assert res_ok["score"] == 100


def test_v3110_ui_and_markdown_routes() -> None:
    for mod in (m_pszd, m_flag, m_lcab, m_form):
        html_resp = asyncio.run(mod.ui_page(None))  # type: ignore[arg-type]
        md_resp = asyncio.run(mod.ui_markdown(None))  # type: ignore[arg-type]
        assert html_resp.status_code == 200
        assert md_resp.status_code == 200
        assert mod.MODULE_CODE in md_resp.body.decode("utf-8")
