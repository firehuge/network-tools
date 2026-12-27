"""Tests for v2750 Firewall Suites FWV165A-FWV165D (incl. live RIPE Stat RPKI ROA helper)."""
import pytest
from app.p4 import (
    fw_enterprise_live_ripe_rpki_roa_bgp_origin_fw_auditor as FWV165A,
    fw_enterprise_cockroach_26257_yugabyte_5433_tidb_distsql_fw_auditor as FWV165B,
    fw_enterprise_pritunl_openvpn_as_943_softether_vpn_admin_fw_auditor as FWV165C,
    fw_enterprise_questdb_8812_pinot_druid_8888_realtime_olap_fw_auditor as FWV165D,
)

def test_fwv165a_bad_vs_good_and_asn_validation():
    bad = FWV165A.evaluate_config(
        "rpki-validation disabled\nfrom untrust to edge source any service tcp-179 action allow\nbgp-auth none\nno maximum-prefix\n"
    )
    good = FWV165A.evaluate_config(
        "set rulebase security rules bgp-peer from untrust to edge source 203.0.113.1/32 service tcp-179-ao action allow log-end yes\n"
    )
    assert bad["finding_count"] >= 4 and bad["score"] < 30
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"
    with pytest.raises(ValueError):
        FWV165A.fetch_live_rpki_validation(0, "198.51.100.0/24")

def test_fwv165b_bad_vs_good():
    bad = FWV165B.evaluate_config('set rulebase security rules crdb-open from user-vlan to distsql-zone source any destination 198.51.100.101 service tcp-26257 action allow\nset rulebase security rules yb-open from untrust to distsql-zone source any destination 198.51.100.102 service tcp-5433 action allow\nset rulebase security rules tikv-open from any to distsql-zone source any destination 198.51.100.103 service tcp-20160 action allow\nset rulebase security rules distsql-wan from distsql-zone to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV165B.evaluate_config('set rulebase security rules crdb-app from app-zone to distsql-zone source 203.0.113.101/32 destination 198.51.100.101/32 service tcp-26257-mtls action allow log-end yes\nset rulebase security rules deny-distsql-wan from distsql-zone to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv165c_bad_vs_good():
    bad = FWV165C.evaluate_config('set rulebase security rules ovpn-admin-wan from untrust to vpn-gw source any destination 198.51.100.110 service tcp-943 action allow\nset rulebase security rules pritunl-wan from untrust to vpn-gw source any destination 198.51.100.111 service pritunl-admin action allow\nset rulebase security rules softether-open from untrust to vpn-gw source any destination 198.51.100.112 service tcp-5555 action allow\nset rulebase security rules vpn-any from vpn-pool to corp-lan source any destination any service any action allow\n')
    good = FWV165C.evaluate_config('set rulebase security rules ovpn-admin-oob from oob-bastion to vpn-gw source 203.0.113.110/32 destination 198.51.100.110/32 service tcp-943-tls action allow log-end yes\nset rulebase security rules vpn-app-scoped from vpn-pool to app-zone source 198.51.100.128/25 destination 203.0.113.50/32 service tcp-443-tls action allow log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv165d_bad_vs_good():
    bad = FWV165D.evaluate_config('set rulebase security rules quest-open from untrust to olap-zone source any destination 198.51.100.121 service tcp-8812 action allow\nset rulebase security rules druid-open from user-vlan to olap-zone source any destination 198.51.100.122 service tcp-8888 action allow\nset rulebase security rules pinot-open from any to olap-zone source any destination 198.51.100.123 service tcp-8099 action allow\nset rulebase security rules olap-wan from olap-zone to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV165D.evaluate_config('set rulebase security rules druid-bi from bi-zone to olap-zone source 203.0.113.122/32 destination 198.51.100.122/32 service tcp-8888-tls action allow log-end yes\nset rulebase security rules deny-olap-wan from olap-zone to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"
