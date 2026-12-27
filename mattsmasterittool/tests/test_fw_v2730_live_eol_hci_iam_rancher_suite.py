"""Tests for v2730 Firewall Suites FWV163A-FWV163D (incl. live endoflife.date helper)."""
import pytest
from app.p4 import (
    fw_enterprise_live_endoflife_fw_os_eol_exposure_auditor as FWV163A,
    fw_enterprise_nutanix_prism_9440_xcpng_openstack_hci_fw_auditor as FWV163B,
    fw_enterprise_pingfed_9031_forgerock_authentik_iam_fw_auditor as FWV163C,
    fw_enterprise_rancher_8443_portainer_kubesphere_k8s_mgmt_fw_auditor as FWV163D,
)

def test_fwv163a_bad_vs_good_and_allowlist():
    bad = FWV163A.evaluate_config(
        "pan-os 10.1\nfortios 6.4\nfrom untrust to fw-mgmt source any action allow\nips-profile none\n"
    )
    good = FWV163A.evaluate_config(
        "pan-os 11.1\nfortios 7.4\nset rulebase security rules mgmt from oob-bastion to fw-mgmt action allow log-end yes\n"
    )
    assert bad["finding_count"] >= 4 and bad["score"] < 40
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"
    with pytest.raises(ValueError):
        FWV163A.fetch_live_endoflife_cycles("not-a-firewall")

def test_fwv163b_bad_vs_good():
    bad = FWV163B.evaluate_config('set rulebase security rules prism-open from user-vlan to hci-mgmt source any destination 198.51.100.220 service tcp-9440 action allow\nset rulebase security rules cvm-open from any to hci-mgmt source any destination 198.51.100.221 service tcp-2009 action allow\nset rulebase security rules os-admin from tenant-zone to hci-mgmt source any destination 198.51.100.222 service tcp-8774 action allow\nset rulebase security rules hci-wan from hci-mgmt to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV163B.evaluate_config('set rulebase security rules prism-oob from oob-bastion to hci-mgmt source 203.0.113.220/32 destination 198.51.100.220/32 service tcp-9440-tls action allow log-end yes\nset rulebase security rules deny-hci-wan from hci-mgmt to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv163c_bad_vs_good():
    bad = FWV163C.evaluate_config('set rulebase security rules pf-admin-wan from untrust to idp-zone source any destination 198.51.100.230 service tcp-9999 action allow\nset rulebase security rules pf-cluster-open from user-vlan to idp-zone source any destination 198.51.100.231 service tcp-7600 action allow\nset rulebase security rules idp-ldap-clear from idp-zone to ad-zone source 198.51.100.230 destination 198.51.100.5 service tcp-389 action allow\nset rulebase security rules idp-wan-any from idp-zone to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV163C.evaluate_config('set rulebase security rules pf-admin-oob from oob-bastion to idp-zone source 203.0.113.230/32 destination 198.51.100.230/32 service tcp-9999-tls action allow log-end yes\nset rulebase security rules idp-ldaps from idp-zone to ad-zone source 198.51.100.230/32 destination 198.51.100.5/32 service tcp-636-tls action allow log-end yes\nset rulebase security rules deny-idp-wan from idp-zone to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv163d_bad_vs_good():
    bad = FWV163D.evaluate_config('set rulebase security rules rancher-wan from untrust to k8s-mgmt source any destination 198.51.100.240 service tcp-8443 action allow\nset rulebase security rules portainer-open from user-vlan to k8s-mgmt source any destination 198.51.100.241 service tcp-9000 action allow\nset rulebase security rules kubesphere-open from untrust to k8s-mgmt source any destination 198.51.100.242 service tcp-30880 action allow\nset rulebase security rules docker-clear from corp-lan to k8s-mgmt source any destination 198.51.100.243 service tcp-2375 action allow\n')
    good = FWV163D.evaluate_config('set rulebase security rules rancher-oob from oob-bastion to k8s-mgmt source 203.0.113.240/32 destination 198.51.100.240/32 service tcp-8443-tls action allow log-end yes\nset rulebase security rules deny-k8s-wan from k8s-mgmt to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"
