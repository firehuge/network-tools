"""Tests for v2740 Firewall Suites FWV164A-FWV164D (incl. live FIRST EPSS v1 helper)."""
import pytest
from app.p4 import (
    fw_enterprise_live_first_epss_perimeter_vpatch_fw_auditor as FWV164A,
    fw_enterprise_freeipa_samba_ad_openldap_kdc_dir_fw_auditor as FWV164B,
    fw_enterprise_traefik_8080_caddy_2019_kong_8001_gw_cp_fw_auditor as FWV164C,
    fw_enterprise_nebula_4242_headscale_netbird_openziti_zt_overlay_fw_auditor as FWV164D,
)

def test_fwv164a_bad_vs_good_and_cve_validation():
    bad = FWV164A.evaluate_config(
        "CVE-2024-3400 unpatched\nfrom untrust to vpn-zone ips-profile none action allow\nthreat-updates disabled\n"
    )
    good = FWV164A.evaluate_config(
        "set rulebase security rules vpn-in from untrust to vpn-zone ips-profile strict action allow log-end yes\n"
    )
    assert bad["finding_count"] >= 3 and bad["score"] < 40
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"
    with pytest.raises(ValueError):
        FWV164A.fetch_live_epss_scores(["NOT-A-CVE"])

def test_fwv164b_bad_vs_good():
    bad = FWV164B.evaluate_config('set rulebase security rules kdc-wan from untrust to dir-zone source any destination 198.51.100.140 service tcp-88 action allow\nset rulebase security rules ldap-clear from app-zone to dir-zone source any destination 198.51.100.140 service tcp-389 action allow\nset rulebase security rules ipa-ui-open from user-vlan to dir-zone source any destination 198.51.100.141 service dogtag-8443 action allow\nset rulebase security rules dir-wan-any from dir-zone to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV164B.evaluate_config('set rulebase security rules ldaps-app from app-zone to dir-zone source 203.0.113.140/32 destination 198.51.100.140/32 service tcp-636-tls action allow log-end yes\nset rulebase security rules deny-dir-wan from dir-zone to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv164c_bad_vs_good():
    bad = FWV164C.evaluate_config('set rulebase security rules traefik-open from untrust to gw-cp source any destination 198.51.100.150 service traefik-8080 action allow\nset rulebase security rules caddy-admin from corp-lan to gw-cp source any destination 198.51.100.151 service tcp-2019 action allow\nset rulebase security rules kong-admin from user-vlan to gw-cp source any destination 198.51.100.152 service tcp-8001 action allow\nset rulebase security rules gw-wan-any from gw-cp to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV164C.evaluate_config('set rulebase security rules kong-oob from oob-bastion to gw-cp source 203.0.113.152/32 destination 198.51.100.152/32 service tcp-8444-mtls action allow log-end yes\nset rulebase security rules deny-gw-wan from gw-cp to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv164d_bad_vs_good():
    bad = FWV164D.evaluate_config('set rulebase security rules nebula-any from untrust to overlay-gw source any destination 198.51.100.160 service udp-4242 action allow\nset rulebase security rules hs-admin-wan from untrust to overlay-gw source any destination 198.51.100.161 service headscale-admin action allow\nset rulebase security rules ziti-mgmt from user-vlan to overlay-gw source any destination 198.51.100.162 service tcp-1280 action allow\nset rulebase security rules exit-any from overlay-exit to corp-lan source any destination any service any action allow\n')
    good = FWV164D.evaluate_config('set rulebase security rules ziti-oob from oob-bastion to overlay-gw source 203.0.113.162/32 destination 198.51.100.162/32 service tcp-1280-mtls action allow log-end yes\nset rulebase security rules deny-shadow-ov from db-tier to untrust source any destination any service udp-4242 action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"
