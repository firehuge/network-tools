"""Tests for v2810 Firewall Suites FWV168A-FWV168D (incl. live ARIN RDAP ASN helper)."""
import pytest
from app.p4 import (
    fw_enterprise_live_arin_rdap_asn_egress_fw_auditor as FWV168A,
    fw_enterprise_metallb_hubble_4245_kube_vip_k8s_speaker_fw_auditor as FWV168B,
    fw_enterprise_coraza_modsecurity_openappsec_bunkerweb_waf_cp_fw_auditor as FWV168C,
    fw_enterprise_strongswan_libreswan_tailscale_derp_3478_ipsec_fw_auditor as FWV168D,
)

def test_fwv168a_bad_vs_good_and_asn_validation():
    bad = FWV168A.evaluate_config(
        "from prod-zone to untrust destination any service any action allow\nbogon-egress allow\nrdap-verify disabled\n"
    )
    good = FWV168A.evaluate_config(
        "set rulebase security rules api-out from prod-zone to untrust source 203.0.113.10/32 destination 198.51.100.44/32 service tcp-443 profile-setting strict-egress action allow log-end yes\n"
    )
    assert bad["finding_count"] >= 4 and bad["score"] < 30
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"
    with pytest.raises(ValueError):
        FWV168A.fetch_live_arin_rdap_asn(0)

def test_fwv168b_bad_vs_good():
    bad = FWV168B.evaluate_config('set rulebase security rules bgp-open from any to k8s-speaker source any destination 198.51.100.191 service tcp-179 action allow\nset rulebase security rules hubble-open from user-vlan to k8s-speaker source any destination 198.51.100.192 service tcp-4245 action allow\nset rulebase security rules gossip-open from any to k8s-speaker source any destination 198.51.100.191 service tcp-7946 action allow\n')
    good = FWV168B.evaluate_config('set rulebase security rules bgp-tor from tor-leaf to k8s-speaker source 203.0.113.191/32 destination 198.51.100.191/32 service tcp-179 action allow log-end yes\nset rulebase security rules hubble-oob from mgmt-oob to k8s-speaker source 203.0.113.192/32 destination 198.51.100.192/32 service tcp-4245-mtls action allow log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv168c_bad_vs_good():
    bad = FWV168C.evaluate_config('set rulebase security rules waf-ui-wan from untrust to waf-dmz source any destination 198.51.100.201 service bunkerweb-ui action allow\nset rulebase security rules origin-bypass from untrust to origin-web source any destination 198.51.100.202 service tcp-443 action allow\nset rulebase security rules waf-wan from waf-dmz to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV168C.evaluate_config('set rulebase security rules waf-to-origin from waf-dmz to origin-web source 198.51.100.201/32 destination 198.51.100.202/32 service tcp-443-mtls action allow log-end yes\nset rulebase security rules deny-origin-wan from untrust to origin-web source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv168d_bad_vs_good():
    bad = FWV168D.evaluate_config('set rulebase security rules ike-any from untrust to vpn-gw source any destination 198.51.100.211 service udp-500 action allow\nset vpn ike-crypto legacy ikev1 aggressive-mode dh-group-2\nset rulebase security rules derp-lan from derp-dmz to corp-lan source 198.51.100.212 destination any service any action allow\n')
    good = FWV168D.evaluate_config('set rulebase security rules ike-peer from untrust to vpn-gw source 203.0.113.211/32 destination 198.51.100.211/32 service udp-4500 action allow log-end yes\nset rulebase security rules deny-derp-lan from derp-dmz to corp-lan source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"
