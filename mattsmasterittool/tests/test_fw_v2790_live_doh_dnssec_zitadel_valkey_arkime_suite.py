"""Tests for v2790 Firewall Suites FWV167A-FWV167D (incl. live Cloudflare DoH DNSSEC helper)."""
import pytest
from app.p4 import (
    fw_enterprise_live_doh_dnssec_resolver_fw_auditor as FWV167A,
    fw_enterprise_zitadel_ory_hydra_kratos_casdoor_oidc_fw_auditor as FWV167B,
    fw_enterprise_dragonfly_valkey_garnet_keydb_cache_fw_auditor as FWV167C,
    fw_enterprise_arkime_8005_malcolm_pcap_sensor_mgmt_fw_auditor as FWV167D,
)

def test_fwv167a_bad_vs_good_and_domain_validation():
    bad = FWV167A.evaluate_config(
        "from untrust to dns-recursive service udp-53 action allow\nfrom any to dns-auth service axfr action allow\ndnssec-validation disabled\n"
    )
    good = FWV167A.evaluate_config(
        "set rulebase security rules dns-out from dns-recursive to untrust source 203.0.113.53/32 service udp-53 profile-setting dns-rpz action allow log-end yes\n"
    )
    assert bad["finding_count"] >= 3 and bad["score"] < 40
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"
    with pytest.raises(ValueError):
        FWV167A.fetch_live_doh_dnssec("not a domain!")

def test_fwv167b_bad_vs_good():
    bad = FWV167B.evaluate_config('set rulebase security rules hydra-admin-wan from untrust to oidc-zone source any destination 198.51.100.161 service tcp-4445 action allow\nset rulebase security rules kratos-admin-open from user-vlan to oidc-zone source any destination 198.51.100.162 service tcp-4434 action allow\nset rulebase security rules oidc-wan from oidc-zone to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV167B.evaluate_config('set rulebase security rules hydra-pub from untrust to oidc-zone source any destination 198.51.100.161/32 service tcp-4444-tls action allow log-end yes\nset rulebase security rules deny-hydra-admin from untrust to oidc-zone source any destination any service tcp-4445 action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv167c_bad_vs_good():
    bad = FWV167C.evaluate_config('set rulebase security rules valkey-open from user-vlan to cache-zone source any destination 198.51.100.171 service tcp-6379 action allow\nset rulebase security rules cluster-open from any to cache-zone source any destination 198.51.100.171 service tcp-16379 action allow\nset rulebase security rules cache-wan from cache-zone to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV167C.evaluate_config('set rulebase security rules valkey-tls from app-zone to cache-zone source 203.0.113.171/32 destination 198.51.100.171/32 service tcp-6379-tls action allow log-end yes\nset rulebase security rules deny-cache-wan from cache-zone to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv167d_bad_vs_good():
    bad = FWV167D.evaluate_config('set rulebase security rules arkime-open from user-vlan to nsm-zone source any destination 198.51.100.181 service tcp-8005 action allow\nset rulebase security rules os-open from any to nsm-zone source any destination 198.51.100.182 service tcp-9200 action allow\nset rulebase security rules sensor-wan from pcap-sensor to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV167D.evaluate_config('set rulebase security rules arkime-soc from soc-oob to nsm-zone source 203.0.113.181/32 destination 198.51.100.181/32 service tcp-8005-tls action allow log-end yes\nset rulebase security rules deny-sensor-wan from pcap-sensor to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"
